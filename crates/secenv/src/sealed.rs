#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use {
    crate::{
        manifest::{SealedFile, SealedFiles, SealedSecret, SealedSecretWrapper, SealedTemplate},
        password::cipher::Cipher,
        process::{CommandTarget, HostProcess},
        recovery::{CrashRecovery, JournalEntry, OriginalContents, RecoverySetup, StaleJournal},
        ssh::SshKeyManager,
    },
    anyhow::{Context, Result},
    base64::Engine,
    hocon::{Hocon, HoconLoader},
    path_clean::PathClean,
    serde_json::Value,
    std::{
        collections::{HashMap, HashSet},
        fs::Permissions,
        fs::{File, OpenOptions},
        io::{Seek, SeekFrom, Write},
        path::{Path, PathBuf},
        sync::{Arc, Mutex},
    },
    zeroize::{Zeroize, Zeroizing},
};

const SSH_MARKER_PREFIX: &str = "ENC[SSH,";
const ARGON2ID_MARKER_PREFIX: &str = "ENC[ARGON2ID.XCHACHA20.POLY1305,";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SealedAlgorithm {
    Ssh,
    Argon2id,
}

impl SealedAlgorithm {
    fn marker_prefix(self) -> &'static str {
        match self {
            | Self::Ssh => SSH_MARKER_PREFIX,
            | Self::Argon2id => ARGON2ID_MARKER_PREFIX,
        }
    }

    fn name(self) -> &'static str {
        match self {
            | Self::Ssh => "SSH",
            | Self::Argon2id => "ARGON2ID.XCHACHA20.POLY1305",
        }
    }
}

/// How one rendered path is undone.
///
/// `rendered` is the descriptor of the file this run wrote. The inode is scrubbed
/// through it, so a rename or a hard link made by the command does not keep the
/// secret. It is `None` until the file is written, and for a run that is gone.
enum CleanupAction {
    /// The path held `contents` before the run.
    Restore {
        path: PathBuf,
        contents: Vec<u8>,
        permissions: Permissions,
        rendered: Option<File>,
    },
    /// The path did not exist before the run.
    Remove { path: PathBuf, rendered: Option<File> },
}

impl CleanupAction {
    fn path(&self) -> &Path {
        match self {
            | Self::Restore { path, .. } | Self::Remove { path, .. } => path,
        }
    }

    fn set_rendered(&mut self, file: File) {
        match self {
            | Self::Restore { rendered, .. } | Self::Remove { rendered, .. } => *rendered = Some(file),
        }
    }

    fn run(&mut self) -> Result<()> {
        match self {
            | Self::Restore {
                path,
                contents,
                permissions,
                rendered,
            } => FileStorage::restore_original(path, contents, permissions, rendered.as_mut()),
            | Self::Remove { path, rendered } => FileStorage::remove_rendered(path, rendered.as_mut()),
        }
    }

    fn journal_entry(&self) -> JournalEntry {
        match self {
            | Self::Restore {
                path,
                contents,
                permissions,
                ..
            } => JournalEntry::Restore {
                path: path.clone(),
                mode: FileStorage::mode_of(permissions),
                contents: OriginalContents::new(contents.clone()),
            },
            | Self::Remove { path, .. } => JournalEntry::Remove { path: path.clone() },
        }
    }

    /// The same undo for a run that is gone. Its descriptors went with it.
    fn from_journal(entry: JournalEntry) -> Result<Self> {
        Ok(match entry {
            | JournalEntry::Restore { path, mode, contents } => Self::Restore {
                permissions: FileStorage::permissions_of(&path, mode)?,
                contents: contents.into_bytes(),
                path,
                rendered: None,
            },
            | JournalEntry::Remove { path } => Self::Remove { path, rendered: None },
        })
    }
}

impl Drop for CleanupAction {
    fn drop(&mut self) {
        if let Self::Restore { contents, .. } = self {
            contents.zeroize();
        }
    }
}

#[derive(Clone)]
pub(crate) struct SealedFileRestorer {
    actions: Arc<Mutex<Vec<CleanupAction>>>,
    lifecycle: Arc<Mutex<LifecycleState>>,
    created_directories: Arc<Mutex<Vec<PathBuf>>>,
    recovery: Arc<Mutex<CrashRecovery>>,
}

enum LifecycleState {
    Active,
    ShuttingDown,
}

impl SealedFileRestorer {
    /// Register the undo for a path. It goes into the crash journal first, so a
    /// path is never rendered without it.
    fn push(&self, action: CleanupAction) -> Result<()> {
        self.recovery
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record(&action.journal_entry())?;
        self.actions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(action);
        Ok(())
    }

    fn note_written(&self, path: &Path, mut rendered: File) -> Result<()> {
        let mut actions = self.actions.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        match actions.iter_mut().rev().find(|action| action.path() == path) {
            | Some(action) => {
                action.set_rendered(rendered);
                Ok(())
            },
            | None => {
                // Nothing would undo this file later, so undo it now.
                FileStorage::remove_rendered(path, Some(&mut rendered))?;
                anyhow::bail!("Missing cleanup action for written secret file '{}'", path.display())
            },
        }
    }

    fn watch_command(&self, target: Option<CommandTarget>) -> Result<()> {
        self.recovery
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .watch(target)
    }

    /// Undo every journal whose run is gone, and say what was done. A journal that
    /// cannot be undone stays for the next run. It does not hold up the others.
    fn recover_stale(directory: &Path) {
        let journals = match StaleJournal::collect(directory) {
            | Ok(journals) => journals,
            | Err(error) => return HostProcess::report(format_args!("WARNING: {error:#}")),
        };
        for journal in journals {
            match Self::undo(journal) {
                | Ok(undone) => {
                    for path in undone {
                        HostProcess::report(format_args!(
                            "secenv: cleaned up '{}' after an interrupted run",
                            path.display()
                        ));
                    }
                },
                | Err(error) => HostProcess::report(format_args!("WARNING: {error:#}")),
            }
        }
    }

    /// Undo the journal at `path` once its run is gone. This is the cleanup guard's
    /// work. It blocks while that run lives.
    pub(crate) fn recover_journal(path: &Path) -> Result<()> {
        if let Some(journal) = StaleJournal::wait_for(path)? {
            Self::undo(journal)?;
        }
        Ok(())
    }

    fn undo(mut journal: StaleJournal) -> Result<Vec<PathBuf>> {
        let mut undone = Vec::new();
        let mut failures = Vec::new();
        for entry in journal.take_entries().into_iter().rev() {
            let path = entry.path().to_path_buf();
            let Some(parent) = path.parent().filter(|parent| parent.is_dir()) else {
                // Nothing can be undone where no directory is. A directory that was
                // deleted took the file with it, but one that was moved still has it.
                HostProcess::report(format_args!(
                    "WARNING: '{}' was rendered by a run that did not clean up, and its directory no longer exists. \
                     If the directory was moved, the file in it still holds the secret.",
                    path.display()
                ));
                continue;
            };
            // A run that died between link and rename leaves a partial file beside the path.
            let swept = FileStorage::sweep_partials(parent);
            match swept.and_then(|()| CleanupAction::from_journal(entry)?.run()) {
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

    fn record_created_directory(&self, path: PathBuf) {
        self.created_directories
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(path);
    }

    fn discard_remove(&self, path: &Path) {
        self.actions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|action| !matches!(action, CleanupAction::Remove { path: action_path, .. } if action_path == path));
    }

    fn while_active<T>(&self, operation: impl FnOnce() -> Result<T>) -> Result<T> {
        let lifecycle = self.lifecycle.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(*lifecycle, LifecycleState::ShuttingDown) {
            anyhow::bail!("Cannot write secret files after restoration has started");
        }
        operation()
    }

    pub(crate) fn restore_all(&self) -> Result<()> {
        let mut lifecycle = self.lifecycle.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        *lifecycle = LifecycleState::ShuttingDown;
        let mut actions = self.actions.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut failures = Vec::new();

        // Last rendered, first undone. An action leaves the list only once it has
        // succeeded. The list is therefore what is still to undo at every point,
        // also when an action panics, and the crash journal is given up only
        // when the list is empty.
        for index in (0..actions.len()).rev() {
            let Some(action) = actions.get_mut(index) else {
                continue;
            };
            match action.run() {
                | Ok(()) => drop(actions.remove(index)),
                | Err(error) => failures.push(format!("{}: {error:#}", action.path().display())),
            }
        }
        let complete = actions.is_empty();
        drop(actions);

        self.remove_empty_created_directories();
        if !complete {
            // The journal stays. The guard or the next run tries again.
            anyhow::bail!("Failed to restore sealed file(s): {}", failures.join("; "));
        }
        self.recovery
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .finish()
    }

    fn remove_empty_created_directories(&self) {
        let mut created = self
            .created_directories
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut directories = std::mem::take(&mut *created);
        directories.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
        directories.dedup();
        for directory in directories {
            if std::fs::remove_dir(&directory).is_err() {
                created.push(directory);
            }
        }
    }
}

struct PreparedTemplate {
    source: PathBuf,
    destination: PathBuf,
    destination_exists: bool,
    secret: SealedSecretWrapper,
}

struct PreparedFile {
    path: PathBuf,
    secret: SealedSecretWrapper,
}

struct PreparedFiles {
    in_place: Vec<PreparedFile>,
    templates: Vec<PreparedTemplate>,
}

struct SelectedFile<'a> {
    source: &'a str,
    secret: &'a SealedSecretWrapper,
}

pub(crate) struct ResolvedSealedSecret {
    algorithm: SealedAlgorithm,
    value: Zeroizing<String>,
    pkcs11: Option<crate::manifest::Pkcs11Key>,
}

impl ResolvedSealedSecret {
    pub(crate) fn pkcs11(&self) -> Option<&crate::manifest::Pkcs11Key> {
        self.pkcs11.as_ref()
    }

    pub(crate) fn material(&self) -> &str {
        self.value.as_str()
    }

    pub(crate) fn load(
        secret: &SealedSecretWrapper,
        sources: &crate::process::SecretSources,
        environment: &crate::process::ChildEnvironment,
        base_dir: &Path,
    ) -> Result<Self> {
        let (algorithm, allocation) = match &secret.inner {
            | SealedSecret::Ssh(_) => (SealedAlgorithm::Ssh, &secret.inner.allocation().inner),
            | SealedSecret::Argon2id(_) => (SealedAlgorithm::Argon2id, &secret.inner.allocation().inner),
        };
        if let crate::manifest::SecretAllocation::Pkcs11(key) = allocation {
            if algorithm != SealedAlgorithm::Ssh {
                anyhow::bail!("A PKCS#11 token key can only encrypt SSH values, not an Argon2id passphrase");
            }
            key.validate()?;
            return Ok(Self {
                algorithm,
                value: Zeroizing::new(String::new()),
                pkcs11: Some(key.clone()),
            });
        }
        Ok(Self {
            algorithm,
            value: Zeroizing::new(
                allocation
                    .resolve(sources, environment, base_dir)
                    .context("Failed to load sealed encryption secret")?,
            ),
            pkcs11: None,
        })
    }

    pub(crate) fn seal_marker(&self, plaintext: &str, ssh_keys: &SshKeyManager) -> Result<String> {
        let ciphertext = match self.algorithm {
            | SealedAlgorithm::Ssh => ssh_keys
                .encrypt_resolved(self, plaintext)
                .context("Failed to encrypt sealed value with SSH key")?,
            | SealedAlgorithm::Argon2id => Cipher::encrypt(self.value.as_str(), plaintext)?,
        };
        Ok(format!(
            "{}{}]",
            self.algorithm.marker_prefix(),
            base64::engine::general_purpose::STANDARD.encode(ciphertext)
        ))
    }

    pub(crate) fn open_marker(&self, marker: &str, ssh_keys: &mut SshKeyManager) -> Result<String> {
        let ciphertext = SealedDocument::decode_marker_for(marker, self.algorithm)
            .context("Invalid sealed value")?
            .context("Value must be a complete ENC[<algorithm>,<base64>] marker")?;
        self.decrypt_payload(&ciphertext, ssh_keys)
            .context("Failed to decrypt sealed value")
    }

    fn decrypt_payload(&self, ciphertext: &[u8], ssh_keys: &mut SshKeyManager) -> Result<String> {
        match self.algorithm {
            | SealedAlgorithm::Ssh => ssh_keys.decrypt_resolved(self, ciphertext),
            | SealedAlgorithm::Argon2id => Cipher::decrypt(self.value.as_str(), ciphertext),
        }
    }
}

impl PreparedFiles {
    fn is_empty(&self) -> bool {
        self.in_place.is_empty() && self.templates.is_empty()
    }
}

pub(crate) struct SealedFileManager {
    base_dir: PathBuf,
    restorer: SealedFileRestorer,
}

impl SealedFileManager {
    /// `recovery` is `None` when no state directory could be found. Such a manager
    /// refuses to render a file, because a killed run could not be cleaned up.
    pub(crate) fn new(base_dir: PathBuf, recovery: Option<RecoverySetup>) -> Result<Self> {
        let base_dir = base_dir.canonicalize().with_context(|| {
            format!(
                "Failed to canonicalize sealed file base directory {}",
                base_dir.display()
            )
        })?;
        FileStorage::refuse_exposed_base(&base_dir)?;
        FileStorage::sweep_partials(&base_dir)?;
        if let Some(setup) = &recovery {
            // A run that was killed left its files behind. Undo them before anything
            // here can take one for a file the user owns.
            SealedFileRestorer::recover_stale(setup.directory());
        }

        Ok(Self {
            base_dir,
            restorer: SealedFileRestorer {
                actions: Arc::new(Mutex::new(Vec::new())),
                lifecycle: Arc::new(Mutex::new(LifecycleState::Active)),
                created_directories: Arc::new(Mutex::new(Vec::new())),
                recovery: Arc::new(Mutex::new(CrashRecovery::new(recovery))),
            },
        })
    }

    #[cfg(test)]
    fn restorer(&self) -> SealedFileRestorer {
        self.restorer.clone()
    }

    /// Tell the cleanup guard which command to stop if secenv dies. `None` clears it.
    pub(crate) fn watch_command(&self, target: Option<CommandTarget>) -> Result<()> {
        self.restorer.watch_command(target)
    }

    /// Drop this manager the way a killed process would: nothing is undone and the
    /// crash journal stays behind without a holder.
    #[cfg(test)]
    fn abandon(self) {
        self.restorer
            .actions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.restorer
            .recovery
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .abandon();
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn unseal<C>(
        &self,
        config: &SealedFiles,
        generated_files: &[String],
        sources: &crate::process::SecretSources,
        environment: &crate::process::ChildEnvironment,
        ssh_keys: &mut SshKeyManager,
        force: bool,
        mut cancelled: C,
    ) -> Result<()>
    where
        C: FnMut() -> bool,
    {
        let prepared = self.prepare(&config.files, &config.templates, generated_files, force)?;
        if prepared.is_empty() {
            return Ok(());
        }
        // Fetch every per-file key before writing any plaintext document.
        let mut loaded_secrets = Vec::with_capacity(prepared.in_place.len() + prepared.templates.len());
        for secret in prepared
            .in_place
            .iter()
            .map(|file| &file.secret)
            .chain(prepared.templates.iter().map(|template| &template.secret))
        {
            loaded_secrets.push(
                ResolvedSealedSecret::load(secret, sources, environment, &self.base_dir)
                    .context("Failed to load encryption secret for sealed file")?,
            );
        }

        let mut loaded_secrets = loaded_secrets.iter();
        self.apply_with_cancel(
            &prepared,
            |_secret, document| {
                let loaded_secret = loaded_secrets
                    .next()
                    .context("Missing preloaded encryption secret for sealed file")?;
                SealedDocument::decrypt(document, loaded_secret, ssh_keys)
            },
            &mut cancelled,
        )
    }

    pub(crate) fn restore_all(&self) -> Result<()> {
        self.restorer.restore_all()
    }

    pub(crate) fn validate_profile(
        &self,
        sealed: Option<&SealedFiles>,
        generated_files: &[String],
        force: bool,
    ) -> Result<()> {
        let mut outputs = HashSet::new();
        for configured_path in generated_files {
            let (path, exists) = self.output_file(configured_path)?;
            if exists && !force {
                anyhow::bail!(
                    "File '{}' already exists. Use --force to overwrite it temporarily.",
                    path.display()
                );
            }
            if !outputs.insert(path) {
                anyhow::bail!("Profile file '{}' is configured more than once", configured_path);
            }
        }
        if let Some(sealed) = sealed {
            self.prepare(&sealed.files, &sealed.templates, generated_files, force)?;
        }
        Ok(())
    }

    pub(crate) fn write_generated(&self, configured_path: &str, contents: &str, force: bool) -> Result<()> {
        self.restorer.while_active(|| {
            let (path, exists) = self.output_file(configured_path)?;
            if exists && !force {
                anyhow::bail!(
                    "File '{}' already exists. Use --force to overwrite it temporarily.",
                    path.display()
                );
            }
            self.prepare_output_cleanup(&path, exists)?;
            self.ensure_private_parent(&path)?;
            let replace_mode = if exists {
                ReplaceMode::Overwrite
            } else {
                ReplaceMode::Create
            };
            match FileStorage::write_atomic(&path, contents.as_bytes(), None, replace_mode) {
                | Ok(rendered) => self.restorer.note_written(&path, rendered),
                | Err(error) => {
                    if !exists {
                        self.restorer.discard_remove(&path);
                    }
                    Err(error).with_context(|| format!("Failed to write temporary file '{}'", path.display()))
                },
            }
        })
    }

    #[cfg(test)]
    fn while_active<T>(&self, operation: impl FnOnce() -> Result<T>) -> Result<T> {
        self.restorer.while_active(operation)
    }

    pub(crate) fn seal_value(
        &self,
        config: &SealedFiles,
        configured_file: &str,
        plaintext: &str,
        ssh_keys: &SshKeyManager,
        sources: &crate::process::SecretSources,
        environment: &crate::process::ChildEnvironment,
    ) -> Result<String> {
        self.prepare(&config.files, &config.templates, &[], true)
            .context("Invalid sealed file configuration")?;
        let selected = Self::select_file(config, configured_file)?;
        ResolvedSealedSecret::load(selected.secret, sources, environment, &self.base_dir)?
            .seal_marker(plaintext, ssh_keys)
    }

    pub(crate) fn seal_path(
        &self,
        config: &SealedFiles,
        configured_file: &str,
        json_pointer: &str,
        ssh_keys: &SshKeyManager,
        sources: &crate::process::SecretSources,
        environment: &crate::process::ChildEnvironment,
    ) -> Result<String> {
        self.prepare(&config.files, &config.templates, &[], true)
            .context("Invalid sealed file configuration")?;
        let selected = Self::select_file(config, configured_file)?;
        let source_path = self.existing_file(selected.source)?;
        let (contents, permissions) = FileStorage::read_original(&source_path)?;
        let contents = Zeroizing::new(contents);
        let document = std::str::from_utf8(&contents)
            .with_context(|| format!("Sealed source '{}' is not valid UTF-8", source_path.display()))?;
        let secret = ResolvedSealedSecret::load(selected.secret, sources, environment, &self.base_dir)?;
        let (rendered, marker) = SealedDocument::seal_path_with(document, json_pointer, |plaintext| {
            secret.seal_marker(plaintext, ssh_keys)
        })?;
        let rendered = Zeroizing::new(rendered);
        FileStorage::write_atomic(
            &source_path,
            rendered.as_bytes(),
            Some(permissions),
            ReplaceMode::Overwrite,
        )
        .with_context(|| format!("Failed to update sealed source '{}'", source_path.display()))?;
        Ok(marker)
    }

    fn select_file<'a>(config: &'a SealedFiles, configured_file: &'a str) -> Result<SelectedFile<'a>> {
        match (config.files.get(configured_file), config.templates.get(configured_file)) {
            | (Some(_), Some(_)) => {
                anyhow::bail!(
                    "Sealed file '{}' is configured as both a file and template",
                    configured_file
                )
            },
            | (Some(file), None) => Ok(SelectedFile {
                source: configured_file,
                secret: &file.secret,
            }),
            | (None, Some(template)) => {
                if config
                    .templates
                    .values()
                    .filter(|candidate| candidate.source == template.source)
                    .count()
                    > 1
                {
                    anyhow::bail!(
                        "Sealed template source '{}' is configured for more than one output",
                        template.source
                    );
                }
                Ok(SelectedFile {
                    source: &template.source,
                    secret: &template.secret,
                })
            },
            | (None, None) => {
                anyhow::bail!(
                    "Sealed file '{}' is not configured in the selected profile",
                    configured_file
                )
            },
        }
    }

    fn prepare(
        &self,
        in_place: &HashMap<String, SealedFile>,
        templates: &HashMap<String, SealedTemplate>,
        generated_files: &[String],
        force: bool,
    ) -> Result<PreparedFiles> {
        let mut prepared_in_place = Vec::with_capacity(in_place.len());
        let mut prepared_templates = Vec::with_capacity(templates.len());
        let mut targets = HashSet::new();
        let mut template_sources = HashSet::new();

        let mut file_entries: Vec<_> = in_place.iter().collect();
        file_entries.sort_by_key(|(path, _)| *path);

        for (configured_path, config) in file_entries {
            let path = self.existing_file(configured_path)?;
            if !targets.insert(path.clone()) {
                anyhow::bail!("Sealed file '{}' is configured more than once", configured_path);
            }
            prepared_in_place.push(PreparedFile {
                path,
                secret: config.secret.clone(),
            });
        }

        let mut template_entries: Vec<_> = templates.iter().collect();
        template_entries.sort_by_key(|(path, _)| *path);

        for (destination, config) in template_entries {
            let source = self.existing_file(&config.source)?;
            let (destination, destination_exists) = self.output_file(destination)?;

            if destination_exists && !force {
                anyhow::bail!(
                    "Sealed template output '{}' already exists. Use --force to overwrite it temporarily.",
                    destination.display()
                );
            }
            if !targets.insert(destination.clone()) {
                anyhow::bail!("Sealed target '{}' is configured more than once", destination.display());
            }
            if !template_sources.insert(source.clone()) {
                anyhow::bail!(
                    "Sealed template source '{}' is configured for more than one output",
                    source.display()
                );
            }
            prepared_templates.push(PreparedTemplate {
                source,
                destination,
                destination_exists,
                secret: config.secret.clone(),
            });
        }

        if let Some(conflict) = targets.intersection(&template_sources).next() {
            anyhow::bail!(
                "Sealed template source '{}' is also configured as an output; use a separate template path",
                conflict.display()
            );
        }

        for generated_file in generated_files {
            let (generated_file, _) = self.output_file(generated_file)?;
            if targets.contains(&generated_file) || template_sources.contains(&generated_file) {
                anyhow::bail!(
                    "Profile file '{}' conflicts with a sealed file, template, or output",
                    generated_file.display()
                );
            }
        }

        Ok(PreparedFiles {
            in_place: prepared_in_place,
            templates: prepared_templates,
        })
    }

    #[cfg(test)]
    fn apply<F>(&self, prepared: &PreparedFiles, decrypt: F) -> Result<()>
    where
        F: FnMut(&SealedSecretWrapper, &str) -> Result<String>,
    {
        self.apply_with_cancel(prepared, decrypt, || false)
    }

    fn apply_with_cancel<F, C>(&self, prepared: &PreparedFiles, mut decrypt: F, mut cancelled: C) -> Result<()>
    where
        F: FnMut(&SealedSecretWrapper, &str) -> Result<String>,
        C: FnMut() -> bool,
    {
        self.restorer.while_active(|| {
            let mut materialized_files = Vec::with_capacity(prepared.in_place.len());
            for file in &prepared.in_place {
                if cancelled() {
                    anyhow::bail!("Interrupted before plaintext files were written");
                }
                let (contents, permissions) = FileStorage::read_original(&file.path)?;
                let document = std::str::from_utf8(&contents)
                    .with_context(|| format!("Sealed file '{}' is not valid UTF-8", file.path.display()))?;
                let decrypted = Zeroizing::new(
                    decrypt(&file.secret, document)
                        .with_context(|| format!("Failed to decrypt sealed file '{}'", file.path.display()))?,
                );
                materialized_files.push((file, contents, permissions, decrypted));
            }

            let mut materialized_templates = Vec::with_capacity(prepared.templates.len());
            for template in &prepared.templates {
                if cancelled() {
                    anyhow::bail!("Interrupted before plaintext files were written");
                }
                let (source, _) = FileStorage::read_original(&template.source)?;
                let source = std::str::from_utf8(&source)
                    .with_context(|| format!("Sealed template '{}' is not valid UTF-8", template.source.display()))?;
                let decrypted =
                    Zeroizing::new(decrypt(&template.secret, source).with_context(|| {
                        format!("Failed to decrypt sealed template '{}'", template.source.display())
                    })?);
                materialized_templates.push((template, decrypted));
            }

            if cancelled() {
                anyhow::bail!("Interrupted before plaintext files were written");
            }

            for (file, contents, permissions, decrypted) in materialized_files {
                self.restorer.push(CleanupAction::Restore {
                    path: file.path.clone(),
                    contents,
                    permissions,
                    rendered: None,
                })?;
                let rendered =
                    FileStorage::write_atomic(&file.path, decrypted.as_bytes(), None, ReplaceMode::Overwrite)
                        .with_context(|| format!("Failed to replace sealed file '{}'", file.path.display()))?;
                self.restorer.note_written(&file.path, rendered)?;
            }

            for (template, decrypted) in materialized_templates {
                self.prepare_output_cleanup(&template.destination, template.destination_exists)?;
                self.ensure_private_parent(&template.destination)?;
                let replace_mode = if template.destination_exists {
                    ReplaceMode::Overwrite
                } else {
                    ReplaceMode::Create
                };
                match FileStorage::write_atomic(&template.destination, decrypted.as_bytes(), None, replace_mode) {
                    | Ok(rendered) => self.restorer.note_written(&template.destination, rendered)?,
                    | Err(error) => {
                        if !template.destination_exists {
                            self.restorer.discard_remove(&template.destination);
                        }
                        return Err(error).with_context(|| {
                            format!(
                                "Failed to write sealed template output '{}'",
                                template.destination.display()
                            )
                        });
                    },
                }
            }

            Ok(())
        })
    }

    fn ensure_private_parent(&self, path: &Path) -> Result<()> {
        let Some(parent) = path.parent() else {
            return Ok(());
        };
        let mut created = Vec::new();
        FileStorage::create_private_directories(parent, &mut created)?;
        for directory in created {
            self.restorer.record_created_directory(directory);
        }
        Ok(())
    }

    fn prepare_output_cleanup(&self, path: &Path, expected_exists: bool) -> Result<()> {
        match (expected_exists, path.try_exists()) {
            | (_, Err(error)) => {
                Err(error).with_context(|| format!("Failed to inspect temporary output '{}'", path.display()))
            },
            | (true, Ok(true)) => {
                let (contents, permissions) = FileStorage::read_original(path)?;
                self.restorer.push(CleanupAction::Restore {
                    path: path.to_path_buf(),
                    contents,
                    permissions,
                    rendered: None,
                })
            },
            | (false, Ok(false)) => self.restorer.push(CleanupAction::Remove {
                path: path.to_path_buf(),
                rendered: None,
            }),
            | _ => {
                anyhow::bail!("Temporary output '{}' changed while preparing it", path.display())
            },
        }
    }

    fn existing_file(&self, configured_path: &str) -> Result<PathBuf> {
        let path = self.resolve(configured_path);
        let link_metadata = std::fs::symlink_metadata(&path)
            .with_context(|| format!("Failed to inspect sealed file '{}'", configured_path))?;
        if link_metadata.file_type().is_symlink() {
            anyhow::bail!("Sealed file '{}' must not be a symbolic link", configured_path);
        }
        if !link_metadata.is_file() {
            anyhow::bail!("Sealed path '{}' is not a regular file", configured_path);
        }
        FileStorage::ensure_single_link(&link_metadata, &path)?;

        let canonical = path
            .canonicalize()
            .with_context(|| format!("Failed to canonicalize sealed file '{}'", configured_path))?;
        self.ensure_contained(&canonical, configured_path)?;
        Ok(canonical)
    }

    fn output_file(&self, configured_path: &str) -> Result<(PathBuf, bool)> {
        let path = self.resolve(configured_path);
        match std::fs::symlink_metadata(&path) {
            | Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    anyhow::bail!(
                        "Sealed template output '{}' must not be a symbolic link",
                        configured_path
                    );
                }
                if !metadata.is_file() {
                    anyhow::bail!("Sealed template output '{}' is not a regular file", configured_path);
                }
                FileStorage::ensure_single_link(&metadata, &path)?;
                let canonical = path
                    .canonicalize()
                    .with_context(|| format!("Failed to canonicalize sealed template output '{}'", configured_path))?;
                self.ensure_contained(&canonical, configured_path)?;
                Ok((canonical, true))
            },
            | Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let path = self.canonicalize_missing_output(&path, configured_path)?;
                Ok((path, false))
            },
            | Err(error) => {
                Err(error).with_context(|| format!("Failed to inspect sealed template output '{}'", configured_path))
            },
        }
    }

    fn canonicalize_missing_output(&self, path: &Path, configured_path: &str) -> Result<PathBuf> {
        let parent = path
            .parent()
            .with_context(|| format!("Sealed template output '{}' has no parent directory", configured_path))?;
        let mut existing_ancestor = parent;
        while !existing_ancestor.exists() {
            existing_ancestor = existing_ancestor.parent().with_context(|| {
                format!(
                    "Could not resolve parent directory for sealed template output '{}'",
                    configured_path
                )
            })?;
        }

        let canonical_ancestor = existing_ancestor.canonicalize().with_context(|| {
            format!(
                "Failed to canonicalize parent of sealed template output '{}'",
                configured_path
            )
        })?;
        self.ensure_contained(&canonical_ancestor, configured_path)?;

        let missing_suffix = parent
            .strip_prefix(existing_ancestor)
            .with_context(|| format!("Failed to resolve sealed template output path '{}'", configured_path))?;
        let file_name = path
            .file_name()
            .with_context(|| format!("Sealed template output '{}' has no file name", configured_path))?;
        let canonical = canonical_ancestor.join(missing_suffix).join(file_name).clean();
        self.ensure_contained(&canonical, configured_path)?;
        Ok(canonical)
    }

    fn ensure_contained(&self, path: &Path, configured_path: &str) -> Result<()> {
        if !path.starts_with(&self.base_dir) {
            anyhow::bail!(
                "Sealed path '{}' escapes the project directory '{}'.",
                configured_path,
                self.base_dir.display()
            );
        }
        Ok(())
    }

    fn resolve(&self, configured_path: &str) -> PathBuf {
        let path = Path::new(configured_path);
        if path.is_absolute() {
            path.to_path_buf().clean()
        } else {
            self.base_dir.join(path).clean()
        }
    }
}

impl Drop for SealedFileManager {
    fn drop(&mut self) {
        if let Err(error) = self.restorer.restore_all() {
            HostProcess::report(format_args!("WARNING: {error:#}"));
        }
    }
}

struct SealedDocument;

struct SensitiveValue(Value);

impl SensitiveValue {
    fn new(value: Value) -> Self {
        Self(value)
    }

    fn as_value(&self) -> &Value {
        &self.0
    }

    fn as_value_mut(&mut self) -> &mut Value {
        &mut self.0
    }

    fn into_value(mut self) -> Value {
        std::mem::replace(&mut self.0, Value::Null)
    }

    fn push(&mut self, value: SensitiveValue) -> Result<()> {
        let Value::Array(values) = &mut self.0 else {
            anyhow::bail!("Cannot append a value to a non-array document node");
        };
        values.push(value.into_value());
        Ok(())
    }

    fn insert(&mut self, key: String, value: SensitiveValue) -> Result<()> {
        let Value::Object(values) = &mut self.0 else {
            anyhow::bail!("Cannot insert a value into a non-object document node");
        };
        values.insert(key, value.into_value());
        Ok(())
    }
}

impl Drop for SensitiveValue {
    fn drop(&mut self) {
        SealedDocument::zeroize_value(&mut self.0);
    }
}

impl SealedDocument {
    fn decrypt(document: &str, secret: &ResolvedSealedSecret, ssh_keys: &mut SshKeyManager) -> Result<String> {
        Self::decrypt_with(document, secret.algorithm, |_marker_algorithm, ciphertext| {
            secret.decrypt_payload(ciphertext, ssh_keys)
        })
    }

    fn decrypt_with<F>(document: &str, algorithm: SealedAlgorithm, mut decrypt: F) -> Result<String>
    where
        F: FnMut(SealedAlgorithm, &[u8]) -> Result<String>,
    {
        Self::reject_substitutions(document)?;
        let mut value = Self::parse_value(document)?;
        let mut decrypted_count = 0;
        Self::decrypt_markers(value.as_value_mut(), "$", algorithm, &mut decrypted_count, &mut decrypt)?;
        if decrypted_count == 0 {
            anyhow::bail!("Document contains no supported ENC[<algorithm>,<base64>] values");
        }

        Self::render(&value)
    }

    fn parse_value(document: &str) -> Result<SensitiveValue> {
        if let Ok(value) = serde_json::from_str(document) {
            return Ok(SensitiveValue::new(value));
        }
        let value = Self::parse_document(document).context("Failed to parse document as HOCON or JSON")?;
        Self::convert(value, "$")
    }

    fn seal_path_with<F>(document: &str, json_pointer: &str, seal: F) -> Result<(String, String)>
    where
        F: FnOnce(&str) -> Result<String>,
    {
        Self::reject_substitutions(document)?;
        let mut value = Self::parse_value(document)?;
        let target = value
            .as_value_mut()
            .pointer_mut(json_pointer)
            .with_context(|| format!("JSON Pointer '{}' does not select a value", json_pointer))?;
        let Value::String(plaintext) = target else {
            anyhow::bail!("JSON Pointer '{}' must select a string value", json_pointer);
        };
        if plaintext.starts_with("ENC[") {
            anyhow::bail!("JSON Pointer '{}' already contains a sealed value", json_pointer);
        }

        let marker = seal(plaintext)?;
        plaintext.zeroize();
        *plaintext = marker.clone();
        Ok((Self::render(&value)?, marker))
    }

    fn render(value: &SensitiveValue) -> Result<String> {
        let mut rendered = serde_json::to_string_pretty(value.as_value()).context("Failed to serialize document")?;
        rendered.push('\n');
        Ok(rendered)
    }

    fn reject_substitutions(document: &str) -> Result<()> {
        if document.contains("${") && serde_json::from_str::<Value>(document).is_err() {
            anyhow::bail!(
                "Sealed documents do not support HOCON substitutions. Duplicate the ENC[...] marker instead of using \
                 ${{...}}, which can copy a decrypted value into another field."
            );
        }
        Ok(())
    }

    fn parse_document(document: &str) -> std::result::Result<Hocon, hocon::Error> {
        let parse = |document| {
            HoconLoader::new()
                .no_system()
                .strict()
                .load_str(document)
                .and_then(|loader| loader.hocon())
        };

        match parse(document) {
            | Ok(value) => Ok(value),
            | Err(_) if !document.trim_start().starts_with(['{', '[']) => parse(&format!("{{\n{}\n}}", document)),
            | Err(error) => Err(error),
        }
    }

    fn convert(value: Hocon, path: &str) -> Result<SensitiveValue> {
        match value {
            | Hocon::String(string) => Ok(SensitiveValue::new(Value::String(string))),
            | Hocon::Array(values) => {
                let mut converted = SensitiveValue::new(Value::Array(Vec::with_capacity(values.len())));
                for (index, value) in values.into_iter().enumerate() {
                    converted.push(Self::convert(value, &format!("{}[{}]", path, index))?)?;
                }
                Ok(converted)
            },
            | Hocon::Hash(values) => {
                let mut converted = SensitiveValue::new(Value::Object(serde_json::Map::with_capacity(values.len())));
                for (key, value) in values {
                    converted.insert(key.clone(), Self::convert(value, &format!("{}.{}", path, key))?)?;
                }
                Ok(converted)
            },
            | Hocon::Integer(value) => Ok(SensitiveValue::new(Value::Number(value.into()))),
            | Hocon::Real(value) => {
                let number = serde_json::Number::from_f64(value)
                    .with_context(|| format!("Non-finite number at {} cannot be represented as JSON", path))?;
                Ok(SensitiveValue::new(Value::Number(number)))
            },
            | Hocon::Boolean(value) => Ok(SensitiveValue::new(Value::Bool(value))),
            | Hocon::Null => Ok(SensitiveValue::new(Value::Null)),
            | Hocon::BadValue(error) => {
                Err(anyhow::anyhow!(error)).with_context(|| format!("Invalid value at {}", path))
            },
        }
    }

    fn decrypt_markers<F>(
        value: &mut Value,
        path: &str,
        expected_algorithm: SealedAlgorithm,
        decrypted_count: &mut usize,
        decrypt: &mut F,
    ) -> Result<()>
    where
        F: FnMut(SealedAlgorithm, &[u8]) -> Result<String>,
    {
        match value {
            | Value::String(string) => {
                if let Some(ciphertext) = Self::decode_marker_for(string, expected_algorithm)
                    .with_context(|| format!("Invalid sealed value at {}", path))?
                {
                    *string = decrypt(expected_algorithm, &ciphertext)
                        .with_context(|| format!("Failed to decrypt sealed value at {}", path))?;
                    *decrypted_count += 1;
                }
            },
            | Value::Array(values) => {
                for (index, value) in values.iter_mut().enumerate() {
                    Self::decrypt_markers(
                        value,
                        &format!("{}[{}]", path, index),
                        expected_algorithm,
                        decrypted_count,
                        decrypt,
                    )?;
                }
            },
            | Value::Object(values) => {
                for (key, value) in values {
                    Self::decrypt_markers(
                        value,
                        &format!("{}.{}", path, key),
                        expected_algorithm,
                        decrypted_count,
                        decrypt,
                    )?;
                }
            },
            | _ => {},
        }
        Ok(())
    }

    fn decode_marker(value: &str) -> Result<Option<(SealedAlgorithm, Vec<u8>)>> {
        if !value.starts_with("ENC[") {
            return Ok(None);
        }

        let (algorithm, encoded) = if let Some(encoded) = value.strip_prefix(SSH_MARKER_PREFIX) {
            (SealedAlgorithm::Ssh, encoded)
        } else if let Some(encoded) = value.strip_prefix(ARGON2ID_MARKER_PREFIX) {
            (SealedAlgorithm::Argon2id, encoded)
        } else {
            anyhow::bail!("Expected ENC[SSH,<base64>] or ENC[ARGON2ID.XCHACHA20.POLY1305,<base64>] marker");
        };
        let encoded = encoded
            .strip_suffix(']')
            .context("Sealed marker is missing closing ']'")?;
        if encoded.is_empty() {
            anyhow::bail!("Encrypted payload is empty");
        }

        let ciphertext = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .context("Encrypted payload is not valid base64")?;
        Ok(Some((algorithm, ciphertext)))
    }

    fn decode_marker_for(value: &str, expected_algorithm: SealedAlgorithm) -> Result<Option<Vec<u8>>> {
        let Some((algorithm, ciphertext)) = Self::decode_marker(value)? else {
            return Ok(None);
        };
        if algorithm != expected_algorithm {
            anyhow::bail!(
                "Sealed marker uses {}, but its secret is configured for {}",
                algorithm.name(),
                expected_algorithm.name()
            );
        }
        Ok(Some(ciphertext))
    }

    fn zeroize_value(value: &mut Value) {
        match value {
            | Value::String(value) => value.zeroize(),
            | Value::Array(values) => {
                for value in values {
                    Self::zeroize_value(value);
                }
            },
            | Value::Object(values) => {
                for value in values.values_mut() {
                    Self::zeroize_value(value);
                }
            },
            | _ => {},
        }
    }
}

struct FileStorage;

impl FileStorage {
    fn read_original(path: &Path) -> Result<(Vec<u8>, Permissions)> {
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
        if metadata.len() > crate::process::MAX_DOCUMENT_BYTES as u64 {
            anyhow::bail!(
                "Sealed target '{}' exceeds the {} byte limit",
                path.display(),
                crate::process::MAX_DOCUMENT_BYTES
            );
        }
        let contents =
            std::fs::read(path).with_context(|| format!("Failed to read sealed target '{}'", path.display()))?;
        Ok((contents, metadata.permissions()))
    }

    #[cfg(unix)]
    fn ensure_single_link(metadata: &std::fs::Metadata, path: &Path) -> Result<()> {
        if metadata.nlink() > 1 {
            anyhow::bail!("Sealed path '{}' must not have hard-link aliases", path.display());
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn ensure_single_link(_metadata: &std::fs::Metadata, _path: &Path) -> Result<()> {
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum ReplaceMode {
    Create,
    Overwrite,
}

impl FileStorage {
    /// Write `contents` to `path` in one step. `restore_permissions` is `None` for a
    /// secret, which is then mode 0600. The returned descriptor is the file at the
    /// path.
    fn write_atomic(
        path: &Path,
        contents: &[u8],
        restore_permissions: Option<Permissions>,
        replace_mode: ReplaceMode,
    ) -> Result<File> {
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

        let mut temporary = SecretTempFile::create(parent)
            .with_context(|| format!("Failed to create temporary file beside '{}'", path.display()))?;
        temporary
            .write_all(contents)
            .with_context(|| format!("Failed to write temporary file for '{}'", path.display()))?;
        if let Some(permissions) = &restore_permissions {
            temporary
                .set_permissions(permissions)
                .with_context(|| format!("Failed to set permissions for temporary file '{}'", path.display()))?;
        } else {
            temporary
                .lock_down()
                .with_context(|| format!("Failed to secure temporary file for '{}'", path.display()))?;
        }
        temporary
            .sync_all()
            .with_context(|| format!("Failed to sync temporary file for '{}'", path.display()))?;
        let file = temporary
            .persist(path, replace_mode)
            .with_context(|| format!("Failed to atomically replace '{}'", path.display()))?;
        // The name exists now. A failure from here on must not leave a secret behind it.
        let secured = match &restore_permissions {
            | None => Self::lock_down_path(path),
            | Some(_) => Ok(()),
        }
        .and_then(|()| Self::sync_directory(parent));
        if let Err(error) = secured {
            if restore_permissions.is_none() {
                let _ = Self::scrub_and_remove(path);
            }
            return Err(error);
        }
        Ok(file)
    }

    /// Put the original contents back at `path`.
    ///
    /// If the path still names the file this run rendered, that inode is overwritten
    /// in place. Otherwise the rendered inode is scrubbed where it is, the original
    /// is written to the path, and what the path held in between is scrubbed too.
    fn restore_original(
        path: &Path,
        contents: &[u8],
        permissions: &Permissions,
        rendered: Option<&mut File>,
    ) -> Result<()> {
        // A failed scrub of the rendered inode is reported last. The path is put
        // right first.
        let (replaced, scrubbed) = match rendered {
            | Some(file) if Self::is_at(path, file) => {
                Self::overwrite_file(file, contents)?;
                file.set_permissions(permissions.clone())
                    .with_context(|| format!("Failed to restore permissions on '{}'", path.display()))?;
                file.sync_all()
                    .with_context(|| format!("Failed to sync restored file '{}'", path.display()))?;
                if let Some(parent) = path.parent() {
                    Self::sync_directory(parent)?;
                }
                return Ok(());
            },
            | Some(file) => (true, Self::scrub_rendered(file, path)),
            | None => (false, Ok(())),
        };
        // Keep a descriptor of what the path holds now. It is scrubbed once the
        // original is back, so the path never lacks its contents.
        let displaced = Self::open_nofollow_write(path).ok();
        Self::write_atomic(path, contents, Some(permissions.clone()), ReplaceMode::Overwrite)?;
        if let Some(mut displaced) = displaced {
            Self::scrub(&mut displaced)
                .with_context(|| format!("Failed to scrub the file that replaced '{}'", path.display()))?;
        }
        if replaced {
            HostProcess::report(format_args!(
                "WARNING: '{}' was replaced while the command ran. The original was restored.",
                path.display()
            ));
        }
        scrubbed
    }

    /// Remove a file this run rendered, and whatever replaced it at the path.
    fn remove_rendered(path: &Path, rendered: Option<&mut File>) -> Result<()> {
        // As above: the path is cleared even when the rendered inode resists.
        let (replaced, scrubbed) = match rendered {
            | Some(file) => {
                let at_path = Self::is_at(path, file);
                let scrubbed = Self::scrub_rendered(file, path);
                if at_path {
                    Self::unlink(path)?;
                    return scrubbed;
                }
                (std::fs::symlink_metadata(path).is_ok(), scrubbed)
            },
            | None => (false, Ok(())),
        };
        Self::scrub_and_remove(path)?;
        if replaced {
            HostProcess::report(format_args!(
                "WARNING: '{}' was replaced while the command ran. The replacement was removed.",
                path.display()
            ));
        }
        scrubbed
    }

    fn scrub_rendered(file: &mut File, path: &Path) -> Result<()> {
        Self::scrub(file).with_context(|| format!("Failed to scrub the secret rendered at '{}'", path.display()))
    }

    /// Scrub and unlink whatever is at `path`. A symbolic link is unlinked, not
    /// followed. A directory is refused.
    fn scrub_and_remove(path: &Path) -> Result<()> {
        let metadata = match std::fs::symlink_metadata(path) {
            | Ok(metadata) => metadata,
            | Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            | Err(error) => return Err(error).with_context(|| format!("Failed to inspect '{}'", path.display())),
        };
        if metadata.is_dir() {
            anyhow::bail!("'{}' is a directory and was left in place", path.display());
        }
        let scrubbed = if metadata.is_file() {
            Self::open_nofollow_write(path)
                .map_err(anyhow::Error::from)
                .and_then(|mut file| Self::scrub(&mut file))
        } else {
            Ok(())
        };
        Self::unlink(path)?;
        scrubbed.with_context(|| format!("Removed '{}', but could not scrub it first", path.display()))
    }

    fn unlink(path: &Path) -> Result<()> {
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

    /// Overwrite the whole inode with zeros and flush it.
    fn scrub(file: &mut File) -> Result<()> {
        let length = file
            .metadata()
            .context("Failed to inspect a secret file before scrubbing")?
            .len();
        file.seek(SeekFrom::Start(0))
            .context("Failed to rewind a secret file before scrubbing")?;
        Self::overwrite_zeros(file, length)?;
        file.sync_all().context("Failed to sync a scrubbed secret file")
    }

    /// True when `path` names the inode behind `file`.
    fn is_at(path: &Path, file: &File) -> bool {
        match (std::fs::symlink_metadata(path), file.metadata()) {
            | (Ok(at_path), Ok(rendered)) => FileIdentity::of(&at_path) == FileIdentity::of(&rendered),
            | _ => false,
        }
    }

    fn mode_of(permissions: &Permissions) -> u32 {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            permissions.mode()
        }
        #[cfg(not(unix))]
        {
            u32::from(permissions.readonly())
        }
    }

    fn permissions_of(path: &Path, mode: u32) -> Result<Permissions> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = path;
            Ok(Permissions::from_mode(mode))
        }
        #[cfg(not(unix))]
        {
            let mut permissions = std::fs::metadata(path)
                .with_context(|| format!("Failed to inspect '{}'", path.display()))?
                .permissions();
            permissions.set_readonly(mode != 0);
            Ok(permissions)
        }
    }

    fn sweep_partials(directory: &Path) -> Result<()> {
        let entries = match std::fs::read_dir(directory) {
            | Ok(entries) => entries,
            | Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            | Err(error) => {
                return Err(error).with_context(|| format!("Failed to inspect directory '{}'", directory.display()));
            },
        };
        for entry in entries {
            let entry = entry.with_context(|| format!("Failed to read directory '{}'", directory.display()))?;
            let name = entry.file_name();
            if !name.to_string_lossy().starts_with(PARTIAL_PREFIX) {
                continue;
            }
            let path = entry.path();
            let metadata = match std::fs::symlink_metadata(&path) {
                | Ok(metadata) => metadata,
                | Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                | Err(error) => {
                    return Err(error).with_context(|| format!("Failed to inspect '{}'", path.display()));
                },
            };
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                continue;
            }
            Self::scrub_and_remove(&path)?;
        }
        Ok(())
    }

    fn refuse_exposed_base(base_dir: &Path) -> Result<()> {
        if base_dir.parent().is_none() || base_dir == Path::new("/") {
            anyhow::bail!("Refusing to render secrets when the config directory is the filesystem root");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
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
}

const PARTIAL_PREFIX: &str = ".secenv-partial-";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FileIdentity {
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
}

impl FileIdentity {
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

enum SecretTempFile {
    #[cfg(target_os = "linux")]
    Unlinked(File),
    Named(tempfile::NamedTempFile),
}

impl SecretTempFile {
    fn create(parent: &Path) -> Result<Self> {
        #[cfg(target_os = "linux")]
        if let Some(file) = Self::open_tmpfile(parent) {
            return Ok(Self::Unlinked(file));
        }
        let named = tempfile::Builder::new()
            .prefix(PARTIAL_PREFIX)
            .rand_bytes(8)
            .tempfile_in(parent)
            .context("Failed to create named temporary file")?;
        Ok(Self::Named(named))
    }

    fn write_all(&mut self, contents: &[u8]) -> std::io::Result<()> {
        self.file_mut().write_all(contents)
    }

    fn set_permissions(&mut self, permissions: &Permissions) -> std::io::Result<()> {
        self.file_mut().set_permissions(permissions.clone())
    }

    fn lock_down(&mut self) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            self.file_mut()
                .set_permissions(Permissions::from_mode(0o600))
                .context("Failed to set mode 0600 on temporary secret file")?;
        }
        Ok(())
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

    /// Give the file its name. The returned descriptor is the file at `path`.
    fn persist(self, path: &Path, replace_mode: ReplaceMode) -> Result<File> {
        match self {
            #[cfg(target_os = "linux")]
            | Self::Unlinked(file) => {
                Self::persist_unlinked(&file, path, replace_mode)?;
                Ok(file)
            },
            | Self::Named(file) => Self::persist_named(file, path, replace_mode),
        }
    }

    fn persist_named(file: tempfile::NamedTempFile, path: &Path, replace_mode: ReplaceMode) -> Result<File> {
        let persist_result = match replace_mode {
            | ReplaceMode::Create => file.persist_noclobber(path),
            | ReplaceMode::Overwrite => file.persist(path),
        };
        persist_result
            .map_err(|error| error.error)
            .with_context(|| format!("Failed to replace '{}'", path.display()))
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
                    let _ = FileStorage::scrub_and_remove(&partial);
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

impl FileStorage {
    fn sync_directory(parent: &Path) -> Result<()> {
        let directory =
            File::open(parent).with_context(|| format!("Failed to open directory '{}'", parent.display()))?;
        directory
            .sync_all()
            .with_context(|| format!("Failed to sync directory '{}'", parent.display()))?;
        Ok(())
    }

    fn open_nofollow_write(path: &Path) -> std::io::Result<File> {
        let mut options = OpenOptions::new();
        options.read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW);
        }
        options.open(path)
    }

    fn overwrite_file(file: &mut File, contents: &[u8]) -> Result<()> {
        let existing = file
            .metadata()
            .context("Failed to inspect file before scrubbing")?
            .len();
        file.seek(SeekFrom::Start(0))
            .context("Failed to rewind file before scrubbing")?;
        file.write_all(contents).context("Failed to overwrite secret file")?;
        if existing > contents.len() as u64 {
            Self::overwrite_zeros(file, existing - contents.len() as u64)?;
        }
        file.set_len(contents.len() as u64)
            .context("Failed to truncate secret file")?;
        Ok(())
    }

    fn overwrite_zeros(file: &mut File, length: u64) -> Result<()> {
        let zeros = [0_u8; 8192];
        let mut remaining = length;
        while remaining > 0 {
            let count = remaining.min(zeros.len() as u64) as usize;
            file.write_all(&zeros[..count]).context("Failed to scrub secret file")?;
            remaining -= count as u64;
        }
        Ok(())
    }

    fn create_private_directories(directory: &Path, created: &mut Vec<PathBuf>) -> Result<()> {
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

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::manifest::{EncodedValue, SealedSecret, SecretAllocation, SecretAllocationWrapper},
        std::{fs, os::unix::fs::PermissionsExt},
    };

    /// A manager whose crash journals live inside `directory`. Two managers made
    /// for one directory see each other's journals, as two runs of one user do.
    fn manager_in(directory: &Path) -> Result<SealedFileManager> {
        let recovery = RecoverySetup::without_guard(directory.join(".secenv-state"));
        SealedFileManager::new(directory.to_path_buf(), Some(recovery))
    }

    fn marker(value: &str) -> String {
        format!(
            "{}{}]",
            SSH_MARKER_PREFIX,
            base64::engine::general_purpose::STANDARD.encode(value)
        )
    }

    fn password_marker(value: &str, passphrase: &str) -> Result<String> {
        Ok(format!(
            "{}{}]",
            ARGON2ID_MARKER_PREFIX,
            base64::engine::general_purpose::STANDARD.encode(Cipher::encrypt(passphrase, value)?)
        ))
    }

    fn fake_decrypt(document: &str) -> Result<String> {
        SealedDocument::decrypt_with(document, SealedAlgorithm::Ssh, |_algorithm, ciphertext| {
            let ciphertext = std::str::from_utf8(ciphertext)?;
            Ok(format!("decrypted:{}", ciphertext))
        })
    }

    fn fake_apply(_secret: &SealedSecretWrapper, document: &str) -> Result<String> {
        fake_decrypt(document)
    }

    fn remote_secret(name: &str) -> SealedSecretWrapper {
        SealedSecretWrapper {
            inner: SealedSecret::Ssh(SecretAllocationWrapper {
                inner: SecretAllocation::Gcp {
                    secret: format!("projects/example/secrets/{}", name),
                    version: None,
                },
            }),
        }
    }

    fn remote_password_secret(name: &str) -> SealedSecretWrapper {
        SealedSecretWrapper {
            inner: SealedSecret::password(SecretAllocation::Gcp {
                secret: format!("projects/example/secrets/{}", name),
                version: None,
            }),
        }
    }

    fn sealed_files(paths: &[&Path]) -> HashMap<String, SealedFile> {
        paths
            .iter()
            .enumerate()
            .map(|(index, path)| {
                (
                    path.display().to_string(),
                    SealedFile {
                        secret: remote_secret(&format!("file-key-{}", index)),
                    },
                )
            })
            .collect()
    }

    fn sealed_templates(paths: &[(&Path, &Path)]) -> HashMap<String, SealedTemplate> {
        paths
            .iter()
            .enumerate()
            .map(|(index, (destination, source))| {
                (
                    destination.display().to_string(),
                    SealedTemplate {
                        source: source.display().to_string(),
                        secret: remote_secret(&format!("template-key-{}", index)),
                    },
                )
            })
            .collect()
    }

    #[test]
    fn decrypts_marked_hocon_values() -> Result<()> {
        let document = format!(
            r#"
            database {{
              host = "localhost"
              password = "{}"
              replicas = [{{ password = "{}" }}]
              port = 5432
            }}
            "#,
            marker("primary"),
            marker("replica")
        );

        let rendered = fake_decrypt(&document)?;
        let value: Value = serde_json::from_str(&rendered)?;

        assert_eq!(value["database"]["host"], "localhost");
        assert_eq!(value["database"]["password"], "decrypted:primary");
        assert_eq!(value["database"]["replicas"][0]["password"], "decrypted:replica");
        assert_eq!(value["database"]["port"], 5432);
        Ok(())
    }

    #[test]
    fn decrypts_marked_json_values() -> Result<()> {
        let document = serde_json::json!({
            "enabled": true,
            "token": marker("json-token"),
            "untouched": "ordinary value",
        })
        .to_string();

        let rendered = fake_decrypt(&document)?;
        let value: Value = serde_json::from_str(&rendered)?;

        assert_eq!(value["enabled"], true);
        assert_eq!(value["token"], "decrypted:json-token");
        assert_eq!(value["untouched"], "ordinary value");
        Ok(())
    }

    #[test]
    fn decrypts_password_values() -> Result<()> {
        let passphrase = "correct horse battery staple";
        let document = serde_json::json!({
            "token": password_marker("password-encrypted", passphrase)?,
        })
        .to_string();
        let mut ssh_keys = SshKeyManager::default();
        let secret = ResolvedSealedSecret {
            algorithm: SealedAlgorithm::Argon2id,
            value: Zeroizing::new(passphrase.to_string()),
            pkcs11: None,
        };

        let rendered = SealedDocument::decrypt(&document, &secret, &mut ssh_keys)?;
        let value: Value = serde_json::from_str(&rendered)?;
        assert_eq!(value["token"], "password-encrypted");

        let ssh_secret = ResolvedSealedSecret {
            algorithm: SealedAlgorithm::Ssh,
            value: Zeroizing::new("not-an-ssh-key".to_string()),
            pkcs11: None,
        };
        let mismatch = SealedDocument::decrypt(&document, &ssh_secret, &mut ssh_keys);
        assert!(format!("{:#}", mismatch.unwrap_err()).contains("configured for SSH"));
        Ok(())
    }

    #[test]
    fn resolved_secret_round_trips_ssh_markers() -> Result<()> {
        let (public_key, private_key) = crate::ssh::SshKeyManager::generate_ed25519();
        let encrypting_secret = ResolvedSealedSecret {
            algorithm: SealedAlgorithm::Ssh,
            value: Zeroizing::new(public_key),
            pkcs11: None,
        };
        let decrypting_secret = ResolvedSealedSecret {
            algorithm: SealedAlgorithm::Ssh,
            value: Zeroizing::new(private_key),
            pkcs11: None,
        };
        let mut ssh_keys = SshKeyManager::default();

        let marker = encrypting_secret.seal_marker("profile-value", &ssh_keys)?;
        assert_eq!(decrypting_secret.open_marker(&marker, &mut ssh_keys)?, "profile-value");
        Ok(())
    }

    #[test]
    fn rejects_missing_and_malformed_markers() {
        let no_marker = fake_decrypt(r#"key = "ordinary value""#).unwrap_err();
        assert!(no_marker.to_string().contains("contains no supported"));

        let malformed = fake_decrypt(r#"key = "ENC[other,value]""#).unwrap_err();
        assert!(format!("{:#}", malformed).contains("Expected ENC[SSH,<base64>]"));

        let invalid_base64 = fake_decrypt(r#"key = "ENC[SSH,not-base64!]""#).unwrap_err();
        assert!(format!("{:#}", invalid_base64).contains("Encrypted payload is not valid base64"));

        let trailing_garbage = fake_decrypt(&format!(r#"{{ key = "{}" }} !!!"#, marker("secret"))).unwrap_err();
        assert!(format!("{:#}", trailing_garbage).contains("Failed to parse document"));
    }

    #[test]
    fn does_not_expand_system_environment_substitutions() {
        let document = format!("secret = \"{}\"\nparent_path = ${{PATH}}", marker("secret"));
        let error = fake_decrypt(&document).unwrap_err();
        assert!(format!("{:#}", error).contains("HOCON substitutions"));
    }

    #[test]
    fn seals_a_string_selected_by_json_pointer() -> Result<()> {
        let existing_marker = marker("existing");
        let document = format!(
            r#"
            database {{
              password = "plaintext"
              existing = "{}"
            }}
            "#,
            existing_marker
        );

        let (rendered, new_marker) = SealedDocument::seal_path_with(&document, "/database/password", |plaintext| {
            assert_eq!(plaintext, "plaintext");
            Ok("ENC[SSH,new-marker]".to_string())
        })?;
        let value: Value = serde_json::from_str(&rendered)?;
        assert_eq!(new_marker, "ENC[SSH,new-marker]");
        assert_eq!(value["database"]["password"], new_marker);
        assert_eq!(value["database"]["existing"], existing_marker);
        Ok(())
    }

    #[test]
    fn json_pointer_sealing_rejects_non_strings_and_sealed_values() {
        let non_string = SealedDocument::seal_path_with(r#"value = 1"#, "/value", |_| Ok("unused".to_string()));
        assert!(format!("{:#}", non_string.unwrap_err()).contains("must select a string"));

        let already_sealed =
            SealedDocument::seal_path_with(&format!(r#"value = "{}""#, marker("existing")), "/value", |_| {
                Ok("unused".to_string())
            });
        assert!(format!("{:#}", already_sealed.unwrap_err()).contains("already contains a sealed value"));

        let substitution = SealedDocument::seal_path_with(
            r#"value = "plaintext"
               copy = ${value}"#,
            "/value",
            |_| Ok("unused".to_string()),
        );
        assert!(format!("{:#}", substitution.unwrap_err()).contains("HOCON substitutions"));

        let json_literal = SealedDocument::seal_path_with(r#"{"value":"${literal}"}"#, "/value", |_| {
            Ok("ENC[SSH,new-marker]".to_string())
        });
        assert!(json_literal.is_ok());
    }

    #[test]
    fn restores_in_place_files_and_removes_template_outputs() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let in_place = directory.path().join("application.conf");
        let template = directory.path().join("credentials.json.sealed");
        let output = directory.path().join("credentials.json");
        let original = format!(r#"password = "{}""#, marker("in-place"));
        fs::write(&in_place, &original)?;
        fs::write(
            &template,
            serde_json::json!({ "token": marker("template") }).to_string(),
        )?;

        #[cfg(unix)]
        let original_mode = fs::metadata(&in_place)?.permissions().mode() & 0o777;

        let manager = manager_in(directory.path())?;
        let in_place_config = sealed_files(&[&in_place]);
        let templates = sealed_templates(&[(&output, &template)]);
        assert!(manager
            .prepare(&in_place_config, &templates, &[template.display().to_string()], false)
            .is_err());
        let prepared = manager.prepare(&in_place_config, &templates, &[], false)?;
        manager.apply(&prepared, fake_apply)?;

        let in_place_value: Value = serde_json::from_str(&fs::read_to_string(&in_place)?)?;
        let output_value: Value = serde_json::from_str(&fs::read_to_string(&output)?)?;
        assert_eq!(in_place_value["password"], "decrypted:in-place");
        assert_eq!(output_value["token"], "decrypted:template");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&in_place)?.permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::metadata(&output)?.permissions().mode() & 0o777, 0o600);
        }

        manager.restore_all()?;
        assert_eq!(fs::read_to_string(&in_place)?, original);
        assert!(!output.exists());
        #[cfg(unix)]
        assert_eq!(fs::metadata(&in_place)?.permissions().mode() & 0o777, original_mode);
        Ok(())
    }

    #[test]
    fn drop_restores_materialized_files() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let in_place = directory.path().join("application.conf");
        let original = format!(r#"password = "{}""#, marker("in-place"));
        fs::write(&in_place, &original)?;

        {
            let manager = manager_in(directory.path())?;
            let prepared = manager.prepare(&sealed_files(&[&in_place]), &HashMap::new(), &[], false)?;
            manager.apply(&prepared, fake_apply)?;
            assert_ne!(fs::read_to_string(&in_place)?, original);
        }

        assert_eq!(fs::read_to_string(&in_place)?, original);
        Ok(())
    }

    #[test]
    fn generated_files_are_removed_or_restored() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let created = directory.path().join("created.secret");
        let existing = directory.path().join("existing.secret");
        fs::write(&existing, "original")?;

        let manager = manager_in(directory.path())?;
        manager.write_generated(&created.display().to_string(), "created plaintext", false)?;
        manager.write_generated(&existing.display().to_string(), "replacement plaintext", true)?;
        assert_eq!(fs::read_to_string(&created)?, "created plaintext");
        assert_eq!(fs::read_to_string(&existing)?, "replacement plaintext");

        manager.restore_all()?;
        assert!(!created.exists());
        assert_eq!(fs::read_to_string(&existing)?, "original");
        Ok(())
    }

    #[test]
    fn manifest_directory_is_the_sealed_path_base() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let project = directory.path().join("project");
        fs::create_dir(&project)?;
        let manifest = crate::manifest::Manifest::example(project.join("secenv.conf"));
        let manager = manager_in(&manifest.source_directory()?)?;

        let output = project.join("generated.secret");
        manager.write_generated("./generated.secret", "plaintext", false)?;
        assert_eq!(fs::read_to_string(&output)?, "plaintext");
        manager.restore_all()?;
        assert!(!output.exists());
        Ok(())
    }

    #[test]
    fn force_restores_an_existing_template_output() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let template = directory.path().join("credentials.json.sealed");
        let output = directory.path().join("credentials.json");
        let original_output = b"existing output\n";
        fs::write(
            &template,
            serde_json::json!({ "token": marker("template") }).to_string(),
        )?;
        fs::write(&output, original_output)?;

        let manager = manager_in(directory.path())?;
        let templates = sealed_templates(&[(&output, &template)]);
        assert!(manager.prepare(&HashMap::new(), &templates, &[], false).is_err());

        let prepared = manager.prepare(&HashMap::new(), &templates, &[], true)?;
        manager.apply(&prepared, fake_apply)?;
        assert_ne!(fs::read(&output)?, original_output);

        manager.restore_all()?;
        assert_eq!(fs::read(&output)?, original_output);
        Ok(())
    }

    #[test]
    fn rejects_a_template_source_shared_by_multiple_outputs() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("shared.json.sealed");
        let first_output = directory.path().join("first.json");
        let second_output = directory.path().join("second.json");
        fs::write(&source, serde_json::json!({ "token": marker("value") }).to_string())?;

        let manager = manager_in(directory.path())?;
        let templates = sealed_templates(&[(&first_output, &source), (&second_output, &source)]);
        assert!(manager.prepare(&HashMap::new(), &templates, &[], false).is_err());
        Ok(())
    }

    #[test]
    fn sealing_rejects_paths_owned_by_multiple_keys() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("shared.json");
        let output = directory.path().join("rendered.json");
        fs::write(&source, serde_json::json!({ "token": "plaintext" }).to_string())?;

        let config = SealedFiles {
            files: sealed_files(&[&source]),
            templates: sealed_templates(&[(&output, &source)]),
        };
        let manager = manager_in(directory.path())?;
        let ssh_keys = SshKeyManager::default();
        let error = manager
            .seal_value(
                &config,
                &source.display().to_string(),
                "plaintext",
                &ssh_keys,
                &crate::process::SecretSources::empty(),
                &crate::process::ChildEnvironment::new(false, None),
            )
            .unwrap_err();
        assert!(format!("{:#}", error).contains("also configured as an output"));
        Ok(())
    }

    #[test]
    fn restores_files_after_a_partial_apply_error() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let first = directory.path().join("first.conf");
        let second = directory.path().join("second.conf");
        let first_original = format!(r#"secret = "{}""#, marker("first"));
        let second_original = format!(r#"secret = "{}""#, marker("second"));
        fs::write(&first, &first_original)?;
        fs::write(&second, &second_original)?;

        let manager = manager_in(directory.path())?;
        let files = sealed_files(&[&first, &second]);
        let prepared = manager.prepare(&files, &HashMap::new(), &[], false)?;
        let mut calls = 0;
        let error = manager
            .apply(&prepared, |_secret, document| {
                calls += 1;
                if calls == 2 {
                    anyhow::bail!("simulated decryption failure");
                }
                fake_decrypt(document)
            })
            .unwrap_err();
        assert!(format!("{:#}", error).contains("simulated decryption failure"));
        assert_eq!(fs::read_to_string(&first)?, first_original);
        assert_eq!(fs::read_to_string(&second)?, second_original);

        manager.restore_all()?;
        assert_eq!(fs::read_to_string(&first)?, first_original);
        assert_eq!(fs::read_to_string(&second)?, second_original);
        Ok(())
    }

    #[test]
    fn each_file_carries_its_own_key() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let first = directory.path().join("first.conf");
        let second = directory.path().join("second.conf");
        fs::write(&first, format!(r#"secret = "{}""#, marker("first")))?;
        fs::write(&second, format!(r#"secret = "{}""#, marker("second")))?;

        let manager = manager_in(directory.path())?;
        let files = sealed_files(&[&first, &second]);
        let prepared = manager.prepare(&files, &HashMap::new(), &[], false)?;
        let mut keys = Vec::new();
        manager.apply(&prepared, |secret, document| {
            let SealedSecret::Ssh(allocation) = &secret.inner else {
                panic!("test key is not SSH");
            };
            let SecretAllocation::Gcp { secret, .. } = &allocation.inner else {
                panic!("test key is not a GCP allocation");
            };
            keys.push(secret.clone());
            fake_decrypt(document)
        })?;

        assert_eq!(keys.len(), 2);
        assert_ne!(keys[0], keys[1]);
        manager.restore_all()?;
        Ok(())
    }

    #[test]
    fn files_can_select_different_encryption_algorithms() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let ssh_file = directory.path().join("ssh.conf");
        let password_file = directory.path().join("password.conf");
        fs::write(&ssh_file, format!(r#"secret = "{}""#, marker("ssh")))?;
        fs::write(&password_file, format!(r#"secret = "{}""#, marker("password")))?;

        let mut files = sealed_files(&[&ssh_file]);
        files.insert(
            password_file.display().to_string(),
            SealedFile {
                secret: remote_password_secret("password-key"),
            },
        );
        let manager = manager_in(directory.path())?;
        let prepared = manager.prepare(&files, &HashMap::new(), &[], false)?;
        let algorithms: Vec<_> = prepared
            .in_place
            .iter()
            .map(|file| match file.secret.inner {
                | SealedSecret::Ssh(_) => SealedAlgorithm::Ssh,
                | SealedSecret::Argon2id(_) => SealedAlgorithm::Argon2id,
            })
            .collect();

        assert!(algorithms.contains(&SealedAlgorithm::Ssh));
        assert!(algorithms.contains(&SealedAlgorithm::Argon2id));
        Ok(())
    }

    #[test]
    fn restoration_waits_for_an_active_replacement() -> Result<()> {
        use std::{sync::mpsc, thread};

        let directory = tempfile::tempdir()?;
        let in_place = directory.path().join("application.conf");
        let original = format!(r#"secret = "{}""#, marker("value"));
        fs::write(&in_place, &original)?;

        let manager = Arc::new(manager_in(directory.path())?);
        let files = sealed_files(&[&in_place]);
        let prepared = manager.prepare(&files, &HashMap::new(), &[], false)?;
        let (started_tx, started_rx) = mpsc::channel();
        let (continue_tx, continue_rx) = mpsc::channel();
        let apply_manager = manager.clone();
        let apply_handle = thread::spawn(move || {
            apply_manager.apply(&prepared, |_secret, document| {
                started_tx.send(()).unwrap();
                continue_rx.recv().unwrap();
                fake_decrypt(document)
            })
        });

        started_rx.recv()?;
        let restorer = manager.restorer();
        let (restored_tx, restored_rx) = mpsc::channel();
        let restore_handle = thread::spawn(move || {
            let result = restorer.restore_all();
            restored_tx.send(()).unwrap();
            result
        });
        assert!(matches!(restored_rx.try_recv(), Err(mpsc::TryRecvError::Empty)));

        continue_tx.send(())?;
        apply_handle.join().unwrap()?;
        restore_handle.join().unwrap()?;
        restored_rx.recv()?;
        assert_eq!(fs::read_to_string(&in_place)?, original);
        Ok(())
    }

    #[test]
    fn does_not_clobber_a_template_output_created_after_validation() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let template = directory.path().join("credentials.json.sealed");
        let output = directory.path().join("credentials.json");
        fs::write(
            &template,
            serde_json::json!({ "token": marker("template") }).to_string(),
        )?;

        let manager = manager_in(directory.path())?;
        let templates = sealed_templates(&[(&output, &template)]);
        let prepared = manager.prepare(&HashMap::new(), &templates, &[], false)?;
        fs::write(&output, "created concurrently")?;

        assert!(manager.apply(&prepared, fake_apply).is_err());
        manager.restore_all()?;
        assert_eq!(fs::read_to_string(&output)?, "created concurrently");
        Ok(())
    }

    #[test]
    fn restoration_prevents_later_secret_file_writes() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let in_place = directory.path().join("application.conf");
        let generated = directory.path().join("generated.txt");
        let original = format!(r#"secret = "{}""#, marker("value"));
        fs::write(&in_place, &original)?;

        let manager = manager_in(directory.path())?;
        let files = sealed_files(&[&in_place]);
        let prepared = manager.prepare(&files, &HashMap::new(), &[], false)?;
        manager.restore_all()?;

        assert!(manager.apply(&prepared, fake_apply).is_err());
        assert!(manager
            .while_active(|| {
                fs::write(&generated, "secret")?;
                Ok(())
            })
            .is_err());
        assert_eq!(fs::read_to_string(&in_place)?, original);
        assert!(!generated.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_paths_that_escape_symlinks_and_non_files() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let project = directory.path().join("project");
        fs::create_dir(&project)?;
        let manager = manager_in(&project)?;

        let outside = directory.path().join("outside.json");
        fs::write(&outside, "{}\n")?;
        let mut escaped = HashMap::new();
        escaped.insert(
            outside.display().to_string(),
            SealedFile {
                secret: remote_secret("outside"),
            },
        );
        let Err(error) = manager.prepare(&escaped, &HashMap::new(), &[], true) else {
            panic!("path outside the project was accepted");
        };
        assert!(error.to_string().contains("escapes"), "{error}");

        let real = project.join("real.json");
        fs::write(&real, "{}\n")?;
        let link = project.join("link.json");
        std::os::unix::fs::symlink(&real, &link)?;
        let mut linked = HashMap::new();
        linked.insert(
            "./link.json".to_string(),
            SealedFile {
                secret: remote_secret("link"),
            },
        );
        let Err(error) = manager.prepare(&linked, &HashMap::new(), &[], true) else {
            panic!("symbolic link was accepted");
        };
        assert!(error.to_string().contains("symbolic link"), "{error}");

        let folder = project.join("folder.json");
        fs::create_dir(&folder)?;
        let mut directory_path = HashMap::new();
        directory_path.insert(
            "./folder.json".to_string(),
            SealedFile {
                secret: remote_secret("folder"),
            },
        );
        let Err(error) = manager.prepare(&directory_path, &HashMap::new(), &[], true) else {
            panic!("directory was accepted as a sealed file");
        };
        assert!(error.to_string().contains("not a regular file"), "{error}");
        Ok(())
    }

    #[test]
    fn cancellation_and_invalid_bytes_do_not_replace_the_sealed_file() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("application.json");
        let original = serde_json::json!({ "token": marker("value") }).to_string();
        fs::write(&source, &original)?;
        let manager = manager_in(directory.path())?;
        let mut files = sealed_files(&[&source]);
        files.get_mut(&source.display().to_string()).unwrap().secret = SealedSecretWrapper {
            inner: SealedSecret::password(SecretAllocation::Literal(EncodedValue::Literal(
                "local-passphrase".to_string(),
            ))),
        };
        let mut ssh_keys = SshKeyManager::default();
        let error = manager
            .unseal(
                &SealedFiles {
                    files: files.clone(),
                    templates: HashMap::new(),
                },
                &[],
                &crate::process::SecretSources::empty(),
                &crate::process::ChildEnvironment::new(false, None),
                &mut ssh_keys,
                true,
                || true,
            )
            .unwrap_err();
        assert!(error.to_string().contains("Interrupted"), "{error}");
        assert_eq!(fs::read_to_string(&source)?, original);

        fs::write(&source, [0xff, 0xfe, 0xfd])?;
        let error = manager
            .unseal(
                &SealedFiles {
                    files,
                    templates: HashMap::new(),
                },
                &[],
                &crate::process::SecretSources::empty(),
                &crate::process::ChildEnvironment::new(false, None),
                &mut ssh_keys,
                true,
                || false,
            )
            .unwrap_err();
        assert!(format!("{error:#}").contains("not valid UTF-8"), "{error:#}");
        assert_eq!(fs::read(&source)?, [0xff, 0xfe, 0xfd]);
        Ok(())
    }

    #[test]
    fn generated_output_is_private_and_conflicts_with_a_sealed_path() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("application.json");
        fs::write(&source, serde_json::json!({ "token": marker("value") }).to_string())?;
        let manager = manager_in(directory.path())?;
        let files = sealed_files(&[&source]);
        let sealed = SealedFiles {
            files,
            templates: HashMap::new(),
        };
        let error = manager
            .validate_profile(Some(&sealed), &[source.display().to_string()], true)
            .unwrap_err();
        assert!(error.to_string().contains("conflicts"), "{error}");

        let output = directory.path().join("secret.txt");
        manager.write_generated(output.to_str().unwrap(), "hidden", false)?;
        let mode = fs::metadata(&output)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        manager.restore_all()?;
        assert!(!output.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_hard_linked_sealed_files() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let in_place = directory.path().join("application.conf");
        let alias = directory.path().join("application-alias.conf");
        fs::write(&in_place, format!(r#"secret = "{}""#, marker("value")))?;
        fs::hard_link(&in_place, &alias)?;

        let manager = manager_in(directory.path())?;
        let files = sealed_files(&[&in_place]);
        let Err(error) = manager.prepare(&files, &HashMap::new(), &[], false) else {
            panic!("hard-linked sealed file was accepted");
        };
        assert!(error.to_string().contains("hard-link aliases"));
        Ok(())
    }

    #[test]
    fn startup_removes_partial_secret_files() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let partial = directory.path().join(".secenv-partial-deadbeef");
        fs::write(&partial, "plaintext-secret")?;
        let _manager = manager_in(directory.path())?;
        assert!(!partial.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_scrubs_plaintext_before_unlinking() -> Result<()> {
        use std::io::{Read, Seek, SeekFrom};

        let directory = tempfile::tempdir()?;
        let output = directory.path().join("secret.txt");
        let manager = manager_in(directory.path())?;
        manager.write_generated(output.to_str().unwrap(), "plaintext-secret", false)?;
        let alias = directory.path().join("secret-alias.txt");
        fs::hard_link(&output, &alias)?;
        let mut held = fs::File::open(&output)?;

        manager.restore_all()?;
        assert!(!output.exists());
        held.seek(SeekFrom::Start(0))?;
        let mut remaining = Vec::new();
        held.read_to_end(&mut remaining)?;
        assert!(
            !remaining
                .windows(b"plaintext-secret".len())
                .any(|window| window == b"plaintext-secret"),
            "{remaining:?}"
        );
        let alias_bytes = fs::read(&alias).unwrap_or_default();
        assert!(
            !alias_bytes
                .windows(b"plaintext-secret".len())
                .any(|window| window == b"plaintext-secret"),
            "{alias_bytes:?}"
        );
        Ok(())
    }

    fn holds(bytes: &[u8], secret: &str) -> bool {
        bytes.windows(secret.len()).any(|window| window == secret.as_bytes())
    }

    fn read_through(mut file: fs::File) -> Result<Vec<u8>> {
        use std::io::Read;

        let mut bytes = Vec::new();
        file.seek(SeekFrom::Start(0))?;
        file.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// A tool that saves by rename puts a new inode at the path. Both inodes hold
    /// the secret, and neither may survive.
    #[cfg(unix)]
    #[test]
    fn cleanup_removes_a_file_that_the_command_replaced() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let output = directory.path().join("secret.txt");
        let manager = manager_in(directory.path())?;
        manager.write_generated(output.to_str().unwrap(), "plaintext-secret", false)?;

        let first_inode = directory.path().join("first-inode.txt");
        fs::hard_link(&output, &first_inode)?;
        let copy = directory.path().join("copy.tmp");
        fs::copy(&output, &copy)?;
        let replacement = fs::File::open(&copy)?;
        fs::rename(&copy, &output)?;

        manager.restore_all()?;
        assert!(!output.exists());
        assert!(!holds(&fs::read(&first_inode)?, "plaintext-secret"));
        assert!(!holds(&read_through(replacement)?, "plaintext-secret"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_scrubs_a_rendered_file_that_the_command_renamed() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let output = directory.path().join("secret.txt");
        let moved = directory.path().join("moved.txt");
        let manager = manager_in(directory.path())?;
        manager.write_generated(output.to_str().unwrap(), "plaintext-secret", false)?;
        fs::rename(&output, &moved)?;

        manager.restore_all()?;
        assert!(!output.exists());
        assert!(!holds(&fs::read(&moved)?, "plaintext-secret"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn an_in_place_file_that_the_command_replaced_is_restored_and_scrubbed() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let in_place = directory.path().join("application.conf");
        let original = format!(r#"secret = "{}""#, marker("value"));
        fs::write(&in_place, &original)?;

        let manager = manager_in(directory.path())?;
        let files = sealed_files(&[&in_place]);
        let prepared = manager.prepare(&files, &HashMap::new(), &[], false)?;
        manager.apply(&prepared, fake_apply)?;
        assert!(fs::read_to_string(&in_place)?.contains("decrypted:value"));

        let rendered = fs::File::open(&in_place)?;
        let copy = directory.path().join("copy.tmp");
        fs::copy(&in_place, &copy)?;
        let replacement = fs::File::open(&copy)?;
        fs::rename(&copy, &in_place)?;

        manager.restore_all()?;
        assert_eq!(fs::read_to_string(&in_place)?, original);
        assert!(!holds(&read_through(rendered)?, "decrypted:value"));
        assert!(!holds(&read_through(replacement)?, "decrypted:value"));
        Ok(())
    }

    /// A killed run undoes nothing. The next run finds its journal and does.
    #[test]
    fn the_next_run_undoes_a_run_that_was_killed() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let in_place = directory.path().join("application.conf");
        let created = directory.path().join("nested/created.txt");
        let existing = directory.path().join("existing.txt");
        let original = format!(r#"secret = "{}""#, marker("value"));
        fs::write(&in_place, &original)?;
        fs::write(&existing, "original")?;

        let killed = manager_in(directory.path())?;
        let files = sealed_files(&[&in_place]);
        let prepared = killed.prepare(&files, &HashMap::new(), &[], false)?;
        killed.apply(&prepared, fake_apply)?;
        killed.write_generated(&created.display().to_string(), "created plaintext", false)?;
        killed.write_generated(&existing.display().to_string(), "replacement plaintext", true)?;
        killed.abandon();
        assert!(fs::read_to_string(&in_place)?.contains("decrypted:value"));
        assert_eq!(fs::read_to_string(&created)?, "created plaintext");
        assert_eq!(fs::read_to_string(&existing)?, "replacement plaintext");

        let next = manager_in(directory.path())?;
        assert_eq!(fs::read_to_string(&in_place)?, original);
        assert!(!created.exists());
        assert_eq!(fs::read_to_string(&existing)?, "original");
        assert_eq!(fs::read_dir(directory.path().join(".secenv-state"))?.count(), 0);

        // The leftover is gone, so it cannot be taken for a file the user owns.
        next.write_generated(&created.display().to_string(), "created plaintext", false)?;
        next.restore_all()?;
        assert!(!created.exists());
        Ok(())
    }

    #[test]
    fn a_journal_that_cannot_be_undone_does_not_hold_up_the_others() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let stuck = directory.path().join("stuck.txt");
        let other = directory.path().join("other.txt");
        let first = manager_in(directory.path())?;
        let second = manager_in(directory.path())?;
        first.write_generated(stuck.to_str().unwrap(), "first secret", false)?;
        second.write_generated(other.to_str().unwrap(), "second secret", false)?;
        first.abandon();
        second.abandon();
        // A directory cannot be removed the way a file is.
        fs::remove_file(&stuck)?;
        fs::create_dir(&stuck)?;

        let _next = manager_in(directory.path())?;
        assert!(!other.exists(), "a journal behind the stuck one was not undone");
        assert!(stuck.is_dir());
        assert_eq!(fs::read_dir(directory.path().join(".secenv-state"))?.count(), 1);
        Ok(())
    }

    /// The journal goes by path. It cannot follow a directory that was moved, and
    /// it must not stay forever for one that was deleted.
    #[test]
    fn a_journal_for_a_directory_that_is_gone_is_given_up() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let output = directory.path().join("nested/secret.txt");
        let killed = manager_in(directory.path())?;
        killed.write_generated(output.to_str().unwrap(), "plaintext-secret", false)?;
        killed.abandon();
        fs::remove_dir_all(directory.path().join("nested"))?;

        let _next = manager_in(directory.path())?;
        assert_eq!(fs::read_dir(directory.path().join(".secenv-state"))?.count(), 0);
        Ok(())
    }

    /// With `--force`, a second run would take the first run's secret for the
    /// original file and put it back at the end.
    #[test]
    fn a_path_that_another_run_rendered_is_refused() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let output = directory.path().join("secret.txt");
        let first = manager_in(directory.path())?;
        first.write_generated(output.to_str().unwrap(), "first secret", false)?;

        let second = manager_in(directory.path())?;
        let error = second
            .write_generated(output.to_str().unwrap(), "second secret", true)
            .unwrap_err();
        assert!(format!("{error:#}").contains("another secenv run"), "{error:#}");
        second.restore_all()?;
        assert_eq!(fs::read_to_string(&output)?, "first secret");

        first.restore_all()?;
        assert!(!output.exists());
        Ok(())
    }

    #[test]
    fn rendering_is_refused_without_a_state_directory() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let output = directory.path().join("secret.txt");
        let manager = SealedFileManager::new(directory.path().to_path_buf(), None)?;
        let error = manager
            .write_generated(output.to_str().unwrap(), "plaintext-secret", false)
            .unwrap_err();
        assert!(format!("{error:#}").contains("state directory"), "{error:#}");
        assert!(!output.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_world_writable_project_directory() -> Result<()> {
        let directory = tempfile::tempdir()?;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o777))?;
        let Err(error) = manager_in(directory.path()) else {
            panic!("world-writable project directory was accepted");
        };
        assert!(error.to_string().contains("world-writable"), "{error}");
        Ok(())
    }
}
