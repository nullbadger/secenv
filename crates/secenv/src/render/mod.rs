//! Renders the files of a profile into the project directory, and takes them
//! out again.
//!
//! A sealed document is replaced by its decrypted form, a sealed template is
//! decrypted to its output path, and a generated file gets its content. Each
//! of them is undone when the command has ended: by this run, by its guard
//! process, or by the next run.

mod cleanup;
mod password;
mod recovery;
mod storage;

pub(crate) use self::recovery::{Guard, Setup};
use {
    self::{
        cleanup::Restorer,
        recovery::journal::{Absolute, Entry, Mode, Original},
        storage::{Protection, ReplaceMode, Storage},
    },
    crate::{
        auth::Session,
        environment::{Policy, Sources},
        manifest::{self, Content, Location, Profile, Sealing},
        process::{Host, Target},
        sealed::{self, Document, Marker},
        ssh::Keyring,
    },
    anyhow::{Context, Result},
    path_clean::PathClean,
    std::path::{Path, PathBuf},
    zeroize::Zeroizing,
};

/// A path that a file is rendered to, and whether a file was there when the
/// plan was made.
struct Output {
    path: Absolute,
    exists: bool,
}

impl Output {
    /// What undoing a write to this path means. The path has to be as it was
    /// when the plan was made.
    fn undo(&self) -> Result<Entry> {
        match (self.exists, self.path.try_exists()) {
            | (_, Err(error)) => {
                Err(error).with_context(|| format!("Failed to inspect temporary output '{}'", self.path.display()))
            },
            | (true, Ok(true)) => {
                let (contents, permissions) = Storage::read_original(&self.path)?;
                Ok(Entry::Restore {
                    path: self.path.clone(),
                    mode: Mode::of(&permissions),
                    contents: Original::new(contents),
                })
            },
            | (false, Ok(false)) => Ok(Entry::Remove {
                path: self.path.clone(),
            }),
            | _ => anyhow::bail!("Temporary output '{}' changed while preparing it", self.path.display()),
        }
    }
}

/// A sealed document that is decrypted where it is.
struct InPlace<S> {
    path: Absolute,
    secret: S,
}

/// A sealed document that is decrypted to another path.
struct Template<S> {
    source: Absolute,
    output: Output,
    secret: S,
}

/// A file that exists only while the command runs.
struct Generated<C> {
    output: Output,
    content: C,
}

/// The sealed documents of a profile. No two of them share a path.
struct Documents<S> {
    in_place: Vec<InPlace<S>>,
    templates: Vec<Template<S>>,
}

impl<S> Documents<S> {
    /// True when `path` is a sealed file, a template, or the output of one.
    fn claims(&self, path: &Path) -> bool {
        self.in_place.iter().any(|file| &*file.path == path)
            || self
                .templates
                .iter()
                .any(|template| &*template.source == path || &*template.output.path == path)
    }
}

/// What a profile renders. Every path is inside the project, is no symbolic
/// link, and is written by one entry only.
///
/// `S` is what opens a sealed document, and `C` is the content of a generated
/// file. A plan is made from the config, which names where each of them comes
/// from. It is rendered once it holds the key material and the text themselves.
pub(crate) struct Plan<S, C> {
    documents: Documents<S>,
    generated: Vec<Generated<C>>,
}

impl<S, C> Plan<S, C> {
    /// The same plan with other secrets and other contents. Contents are
    /// converted first, then the secrets of the files, then those of the templates.
    fn map<T, D>(
        self,
        mut secret: impl FnMut(S) -> Result<T>,
        mut content: impl FnMut(&Path, C) -> Result<D>,
    ) -> Result<Plan<T, D>> {
        let mut generated = Vec::with_capacity(self.generated.len());
        for file in self.generated {
            generated.push(Generated {
                content: content(&file.output.path, file.content)?,
                output: file.output,
            });
        }
        let mut in_place = Vec::with_capacity(self.documents.in_place.len());
        for file in self.documents.in_place {
            in_place.push(InPlace {
                path: file.path,
                secret: secret(file.secret)?,
            });
        }
        let mut templates = Vec::with_capacity(self.documents.templates.len());
        for template in self.documents.templates {
            templates.push(Template {
                source: template.source,
                output: template.output,
                secret: secret(template.secret)?,
            });
        }
        Ok(Plan {
            documents: Documents { in_place, templates },
            generated,
        })
    }
}

impl Plan<&Sealing, &Content> {
    /// Fetch the content of every generated file and the key of every sealed
    /// document. This can call a provider CLI and can ask for a passphrase.
    ///
    /// Nothing is written before all of them are there. No signal is handled
    /// yet either, so one that arrives here ends secenv at once.
    pub(crate) fn resolve(
        self,
        keyring: &mut Keyring,
        sources: &Sources,
        policy: &Policy,
        base: &Path,
    ) -> Result<Plan<sealed::Secret, Zeroizing<String>>> {
        self.map(
            |sealing| {
                sealing
                    .resolve(sources, policy, base)
                    .context("Failed to load encryption secret for sealed file")
            },
            |path, content| {
                content
                    .resolve(keyring, sources, policy, base)
                    .with_context(|| format!("Failed to resolve temporary file '{}'", path.display()))
            },
        )
    }
}

/// The directory of a config, and the files that secenv renders in it.
///
/// Every rendered file is undone when this value is finished or dropped.
/// `finish` takes the value, so nothing is rendered after the cleanup.
pub(crate) struct Project {
    base: PathBuf,
    restorer: Restorer,
    finished: bool,
}

impl Project {
    const INTERRUPTED: &'static str = "Interrupted before plaintext files were written";

    /// `recovery` is `None` when no state directory could be found. Such a project
    /// refuses to render a file, because a killed run could not be cleaned up.
    pub(crate) fn open(directory: &Path, recovery: Option<Setup>) -> Result<Self> {
        let base = directory.canonicalize().with_context(|| {
            format!(
                "Failed to canonicalize sealed file base directory {}",
                directory.display()
            )
        })?;
        Storage::refuse_exposed_base(&base)?;
        Storage::sweep_partials(&base)?;
        if let Some(setup) = &recovery {
            // A run that was killed left its files behind. Undo them before anything
            // here can take one for a file the user owns.
            Restorer::recover_stale(setup.directory());
        }
        Ok(Self {
            base,
            restorer: Restorer::new(recovery),
            finished: false,
        })
    }

    /// Undo the journal at `path` once the run that wrote it is gone. This is the
    /// work of the cleanup guard. It blocks while that run lives.
    pub(crate) fn recover_journal(path: &Path) -> Result<()> {
        Restorer::recover_journal(path)
    }

    /// Check every path that `profile` renders, and say what is rendered where.
    /// An output that exists is an error unless `force` allows replacing it for
    /// the time of the command.
    pub(crate) fn plan<'a>(&self, profile: &'a Profile, force: bool) -> Result<Plan<&'a Sealing, &'a Content>> {
        let mut files: Vec<_> = profile.files.iter().collect();
        files.sort_by_key(|(location, _)| *location);
        let mut generated: Vec<Generated<&Content>> = Vec::with_capacity(files.len());
        for (location, content) in files {
            let output = self.output_file(location)?;
            if output.exists && !force {
                anyhow::bail!(
                    "File '{}' already exists. Use --force to overwrite it temporarily.",
                    output.path.display()
                );
            }
            if generated.iter().any(|other| other.output.path == output.path) {
                anyhow::bail!("Profile file '{location}' is configured more than once");
            }
            generated.push(Generated { output, content });
        }

        let documents = self.plan_documents(&profile.sealed, force)?;
        if let Some(conflict) = generated.iter().find(|file| documents.claims(&file.output.path)) {
            anyhow::bail!(
                "Profile file '{}' conflicts with a sealed file, template, or output",
                conflict.output.path.display()
            );
        }
        Ok(Plan { documents, generated })
    }

    fn plan_documents<'a>(&self, sealed: &'a manifest::sealed::Files, force: bool) -> Result<Documents<&'a Sealing>> {
        let mut files: Vec<_> = sealed.files.iter().collect();
        files.sort_by_key(|(location, _)| *location);
        let mut in_place: Vec<InPlace<&Sealing>> = Vec::with_capacity(files.len());
        for (location, file) in files {
            let path = self.existing_file(location)?;
            if in_place.iter().any(|other| other.path == path) {
                anyhow::bail!("Sealed file '{location}' is configured more than once");
            }
            in_place.push(InPlace {
                path,
                secret: &file.secret,
            });
        }

        let mut entries: Vec<_> = sealed.templates.iter().collect();
        entries.sort_by_key(|(location, _)| *location);
        let mut templates: Vec<Template<&Sealing>> = Vec::with_capacity(entries.len());
        for (location, template) in entries {
            let source = self.existing_file(&template.source)?;
            let output = self.output_file(location)?;
            if output.exists && !force {
                anyhow::bail!(
                    "Sealed template output '{}' already exists. Use --force to overwrite it temporarily.",
                    output.path.display()
                );
            }
            let taken = in_place.iter().any(|file| file.path == output.path)
                || templates.iter().any(|other| other.output.path == output.path);
            if taken {
                anyhow::bail!("Sealed target '{}' is configured more than once", output.path.display());
            }
            if templates.iter().any(|other| other.source == source) {
                anyhow::bail!(
                    "Sealed template source '{}' is configured for more than one output",
                    source.display()
                );
            }
            templates.push(Template {
                source,
                output,
                secret: &template.secret,
            });
        }

        // Rendering would replace the template before or after it is read.
        let written = |path: &Absolute| {
            in_place.iter().any(|file| &file.path == path) || templates.iter().any(|other| &other.output.path == path)
        };
        if let Some(conflict) = templates.iter().find(|template| written(&template.source)) {
            anyhow::bail!(
                "Sealed template source '{}' is also configured as an output; use a separate template path",
                conflict.source.display()
            );
        }
        Ok(Documents { in_place, templates })
    }

    /// Write every file of the plan. `cancelled` is asked before each decryption
    /// and before the first write. Once it says yes, nothing more is written.
    pub(crate) fn render(
        &mut self,
        plan: Plan<sealed::Secret, Zeroizing<String>>,
        session: &mut Session,
        cancelled: impl FnMut() -> bool,
    ) -> Result<()> {
        self.render_with(plan, |secret, document| document.unseal(secret, session), cancelled)
    }

    fn render_with<S, C: AsRef<[u8]>>(
        &mut self,
        plan: Plan<S, C>,
        mut unseal: impl FnMut(&S, &mut Document) -> Result<()>,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<()> {
        // Every document is decrypted before the first one is written. A wrong
        // key or a malformed marker then changes no file.
        let mut in_place = Vec::with_capacity(plan.documents.in_place.len());
        for file in &plan.documents.in_place {
            if cancelled() {
                anyhow::bail!(Self::INTERRUPTED);
            }
            let (contents, permissions) = Storage::read_original(&file.path)?;
            let decrypted = std::str::from_utf8(&contents)
                .with_context(|| format!("Sealed file '{}' is not valid UTF-8", file.path.display()))
                .and_then(|text| {
                    Self::unsealed(text, &file.secret, &mut unseal)
                        .with_context(|| format!("Failed to decrypt sealed file '{}'", file.path.display()))
                })?;
            let undo = Entry::Restore {
                path: file.path.clone(),
                mode: Mode::of(&permissions),
                contents: Original::new(contents),
            };
            in_place.push((undo, decrypted));
        }

        let mut templates = Vec::with_capacity(plan.documents.templates.len());
        for template in &plan.documents.templates {
            if cancelled() {
                anyhow::bail!(Self::INTERRUPTED);
            }
            let (contents, _) = Storage::read_original(&template.source)?;
            let decrypted = std::str::from_utf8(&contents)
                .with_context(|| format!("Sealed template '{}' is not valid UTF-8", template.source.display()))
                .and_then(|text| {
                    Self::unsealed(text, &template.secret, &mut unseal)
                        .with_context(|| format!("Failed to decrypt sealed template '{}'", template.source.display()))
                })?;
            templates.push((&template.output, decrypted));
        }

        if cancelled() {
            anyhow::bail!(Self::INTERRUPTED);
        }

        for (undo, decrypted) in in_place {
            let path = undo.path().to_path_buf();
            self.restorer
                .render(undo, decrypted.as_bytes())
                .with_context(|| format!("Failed to replace sealed file '{}'", path.display()))?;
        }
        for (output, decrypted) in templates {
            self.restorer
                .render(output.undo()?, decrypted.as_bytes())
                .with_context(|| format!("Failed to write sealed template output '{}'", output.path.display()))?;
        }
        for file in &plan.generated {
            if cancelled() {
                anyhow::bail!(Self::INTERRUPTED);
            }
            self.restorer
                .render(file.output.undo()?, file.content.as_ref())
                .with_context(|| format!("Failed to write temporary file '{}'", file.output.path.display()))?;
        }
        Ok(())
    }

    /// The decrypted form of a sealed document.
    fn unsealed<S>(
        text: &str,
        secret: &S,
        unseal: &mut impl FnMut(&S, &mut Document) -> Result<()>,
    ) -> Result<Zeroizing<String>> {
        let mut document = Document::parse(text)?;
        unseal(secret, &mut document)?;
        document.render()
    }

    /// Tell the cleanup guard which command to stop if secenv dies. `None` clears it.
    pub(crate) fn watch_command(&mut self, target: Option<Target>) -> Result<()> {
        self.restorer.watch_command(target)
    }

    /// Undo every rendered file. After a failure the crash journal stays, and the
    /// guard or the next run tries again.
    pub(crate) fn finish(mut self) -> Result<()> {
        self.finished = true;
        self.restorer.restore_all()
    }

    /// The marker for `plaintext`, made with the key of the sealed document that
    /// the config names `file`. No file is changed.
    pub(crate) fn seal_value(
        &self,
        sealed: &manifest::sealed::Files,
        file: &Location,
        plaintext: &str,
        session: &Session,
        sources: &Sources,
        policy: &Policy,
    ) -> Result<Marker> {
        let (_, sealing) = self.sealed_document(sealed, file)?;
        sealing.resolve(sources, policy, &self.base)?.seal(plaintext, session)
    }

    /// Seal or wrap one string and persist the edited document.
    pub(crate) fn seal_path(
        &self,
        sealed: &manifest::sealed::Files,
        file: &Location,
        edit: &sealed::Edit,
        session: &mut Session,
        sources: &Sources,
        policy: &Policy,
    ) -> Result<Marker> {
        let (source, sealing) = self.sealed_document(sealed, file)?;
        let source = self.existing_file(source)?;
        let (contents, permissions) = Storage::read_original(&source)?;
        let contents = Zeroizing::new(contents);
        let text = std::str::from_utf8(&contents)
            .with_context(|| format!("Sealed source '{}' is not valid UTF-8", source.display()))?;
        let secret = sealing.resolve(sources, policy, &self.base)?;
        let mut document = Document::parse(text)?;
        let marker = document.edit(edit, &secret, session)?;
        let rendered = document.render()?;
        if rendered.len() > Document::MAX_BYTES {
            anyhow::bail!("Updated sealed document exceeds the {} byte limit", Document::MAX_BYTES);
        }
        Storage::write_atomic(
            &source,
            rendered.as_bytes(),
            Protection::Original(permissions),
            ReplaceMode::Overwrite,
        )
        .with_context(|| format!("Failed to update sealed source '{}'", source.display()))?;
        Ok(marker)
    }

    /// The document that `file` names, by the path that holds its sealed form,
    /// and its key. An in-place file is named by its own path, and a template by
    /// its output.
    fn sealed_document<'a>(
        &self,
        sealed: &'a manifest::sealed::Files,
        file: &'a Location,
    ) -> Result<(&'a Location, &'a Sealing)> {
        self.plan_documents(sealed, true)
            .context("Invalid sealed file configuration")?;
        match (sealed.files.get(file), sealed.templates.get(file)) {
            | (Some(in_place), None) => Ok((file, &in_place.secret)),
            | (None, Some(template)) => Ok((&template.source, &template.secret)),
            | (Some(_), Some(_)) => anyhow::bail!("Sealed file '{file}' is configured as both a file and template"),
            | (None, None) => anyhow::bail!("Sealed file '{file}' is not configured in the selected profile"),
        }
    }

    /// The canonical path of a regular file inside the project. It is no symbolic
    /// link and has no second name.
    fn existing_file(&self, location: &Location) -> Result<Absolute> {
        let path = location.resolve(&self.base);
        let metadata =
            std::fs::symlink_metadata(&path).with_context(|| format!("Failed to inspect sealed file '{location}'"))?;
        if metadata.file_type().is_symlink() {
            anyhow::bail!("Sealed file '{location}' must not be a symbolic link");
        }
        if !metadata.is_file() {
            anyhow::bail!("Sealed path '{location}' is not a regular file");
        }
        Storage::ensure_single_link(&metadata, &path)?;
        let canonical = path
            .canonicalize()
            .with_context(|| format!("Failed to canonicalize sealed file '{location}'"))?;
        self.contained(canonical, location)
    }

    /// The canonical path that a file is rendered to, inside the project. What
    /// is there already is a regular file with one name.
    fn output_file(&self, location: &Location) -> Result<Output> {
        let path = location.resolve(&self.base);
        match std::fs::symlink_metadata(&path) {
            | Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    anyhow::bail!("Sealed template output '{location}' must not be a symbolic link");
                }
                if !metadata.is_file() {
                    anyhow::bail!("Sealed template output '{location}' is not a regular file");
                }
                Storage::ensure_single_link(&metadata, &path)?;
                let canonical = path
                    .canonicalize()
                    .with_context(|| format!("Failed to canonicalize sealed template output '{location}'"))?;
                Ok(Output {
                    path: self.contained(canonical, location)?,
                    exists: true,
                })
            },
            | Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Output {
                path: self.missing_output(&path, location)?,
                exists: false,
            }),
            | Err(error) => {
                Err(error).with_context(|| format!("Failed to inspect sealed template output '{location}'"))
            },
        }
    }

    /// The canonical form of a path that does not exist yet: the canonical form
    /// of its nearest existing directory, and below it the names as configured.
    fn missing_output(&self, path: &Path, location: &Location) -> Result<Absolute> {
        let parent = path
            .parent()
            .with_context(|| format!("Sealed template output '{location}' has no parent directory"))?;
        let mut existing_ancestor = parent;
        while !existing_ancestor.exists() {
            existing_ancestor = existing_ancestor.parent().with_context(|| {
                format!("Could not resolve parent directory for sealed template output '{location}'")
            })?;
        }

        let canonical_ancestor = existing_ancestor
            .canonicalize()
            .with_context(|| format!("Failed to canonicalize parent of sealed template output '{location}'"))?;
        self.ensure_contained(&canonical_ancestor, location)?;

        let missing_suffix = parent
            .strip_prefix(existing_ancestor)
            .with_context(|| format!("Failed to resolve sealed template output path '{location}'"))?;
        let file_name = path
            .file_name()
            .with_context(|| format!("Sealed template output '{location}' has no file name"))?;
        self.contained(
            canonical_ancestor.join(missing_suffix).join(file_name).clean(),
            location,
        )
    }

    fn contained(&self, path: PathBuf, location: &Location) -> Result<Absolute> {
        self.ensure_contained(&path, location)?;
        Absolute::try_from(path)
    }

    fn ensure_contained(&self, path: &Path, location: &Location) -> Result<()> {
        if !path.starts_with(&self.base) {
            anyhow::bail!(
                "Sealed path '{location}' escapes the project directory '{}'.",
                self.base.display()
            );
        }
        Ok(())
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        if let Err(error) = self.restorer.restore_all() {
            Host::report(format_args!("WARNING: {error:#}"));
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use {
        super::{recovery::journal::Live, *},
        crate::{manifest::Manifest, sealed::Algorithm},
        std::{
            fs,
            io::{Read, Seek, SeekFrom},
            os::unix::fs::PermissionsExt,
        },
    };

    /// The text of a profile, by the files it renders.
    #[derive(Default)]
    struct Config {
        files: Vec<String>,
        templates: Vec<String>,
        generated: Vec<String>,
    }

    impl Config {
        /// A sealed file with a key of its own. The key is in a cloud store, so
        /// nothing here may fetch it.
        fn in_place(self, path: &Path) -> Self {
            let key = format!(
                "secret.ssh.gcp.secret = \"projects/example/secrets/file-key-{}\"",
                self.files.len()
            );
            self.in_place_with(path, &key)
        }

        fn in_place_with(mut self, path: &Path, secret: &str) -> Self {
            self.files.push(format!("\"{}\" {{ {secret} }}", path.display()));
            self
        }

        fn template(mut self, output: &Path, source: &Path) -> Self {
            self.templates.push(format!(
                "\"{}\" {{\n source = \"{}\"\n secret.ssh.gcp.secret = \"projects/example/secrets/template-key-{}\"\n}}",
                output.display(),
                source.display(),
                self.templates.len()
            ));
            self
        }

        fn generated(mut self, path: &Path, text: &str) -> Self {
            self.generated
                .push(format!("\"{}\" {{ plain.literal = \"{text}\" }}", path.display()));
            self
        }

        fn text(&self) -> String {
            format!(
                "version = \"0.0.0\"\nprofiles.default {{\n sealed {{\n files {{\n{}\n}}\n templates {{\n{}\n}}\n}}\n files \
                 {{\n{}\n}}\n}}\n",
                self.files.join("\n"),
                self.templates.join("\n"),
                self.generated.join("\n")
            )
        }
    }

    /// A project directory with its own state directory. Two projects opened in
    /// one fixture see each other's journals, as two runs of one user do.
    struct Fixture {
        directory: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Result<Self> {
            Ok(Self {
                directory: tempfile::tempdir()?,
            })
        }

        fn path(&self, name: &str) -> PathBuf {
            self.directory.path().join(name)
        }

        fn open(&self) -> Result<Project> {
            Project::open(self.directory.path(), Some(Setup::without_guard(self.state())))
        }

        fn state(&self) -> PathBuf {
            self.path(".secenv-state")
        }

        fn journals(&self) -> usize {
            Live::count(&self.state())
        }

        fn profile(&self, config: &Config) -> Result<Profile> {
            Ok(Manifest::of(&config.text(), self.directory.path())?
                .select("default")?
                .profile)
        }

        /// A document with one marker whose payload is `payload`. The result is
        /// its path and its text.
        fn sealed(&self, name: &str, payload: &str) -> Result<(PathBuf, String)> {
            let path = self.path(name);
            let text = format!("secret = \"{}\"", Self::marker(payload));
            fs::write(&path, &text)?;
            Ok((path, text))
        }

        fn marker(payload: &str) -> String {
            Marker::fake(Algorithm::Ssh, payload).to_string()
        }

        fn holds(bytes: &[u8], secret: &str) -> bool {
            bytes.windows(secret.len()).any(|window| window == secret.as_bytes())
        }

        /// Everything the inode behind `file` holds now.
        fn read_through(mut file: fs::File) -> Result<Vec<u8>> {
            let mut bytes = Vec::new();
            file.seek(SeekFrom::Start(0))?;
            file.read_to_end(&mut bytes)?;
            Ok(bytes)
        }

        fn mode(path: &Path) -> Result<u32> {
            Ok(fs::metadata(path)?.permissions().mode() & 0o777)
        }
    }

    impl<'a> Plan<&'a Sealing, &'a Content> {
        /// The plan with the contents of its generated files, and with the keys
        /// as the config names them. No test fetches a key.
        fn with_contents(self) -> Result<Plan<&'a Sealing, Zeroizing<String>>> {
            let mut keyring = Keyring::default();
            self.map(Ok, |_, content| {
                content.resolve(&mut keyring, &Sources::default(), &Policy::default(), Path::new("/"))
            })
        }
    }

    impl Project {
        /// Render `config` with a stand-in for decryption: each marker becomes
        /// `decrypted:<its payload>`.
        fn render_echo(&mut self, profile: &Profile, force: bool) -> Result<()> {
            let plan = self.plan(profile, force)?.with_contents()?;
            self.render_with(plan, |_, document| document.unseal_by_echo(), || false)
        }

        /// Drop this project the way a killed process would: nothing is undone and
        /// the crash journal stays behind without a holder.
        fn abandon(mut self) {
            self.restorer.abandon();
            self.finished = true;
        }
    }

    #[test]
    fn restores_in_place_files_and_removes_template_outputs() -> Result<()> {
        let fixture = Fixture::new()?;
        let (in_place, original) = fixture.sealed("application.conf", "in-place")?;
        let (template, _) = fixture.sealed("credentials.json.sealed", "template")?;
        let output = fixture.path("credentials.json");
        fs::set_permissions(&in_place, fs::Permissions::from_mode(0o640))?;

        let mut project = fixture.open()?;
        let conflicting = Config::default()
            .in_place(&in_place)
            .template(&output, &template)
            .generated(&template, "text");
        let error = project
            .plan(&fixture.profile(&conflicting)?, true)
            .err()
            .context("a generated file on a template was accepted")?;
        assert!(error.to_string().contains("conflicts"), "{error}");

        let profile = fixture.profile(&Config::default().in_place(&in_place).template(&output, &template))?;
        project.render_echo(&profile, false)?;
        let in_place_value: serde_json::Value = serde_json::from_str(&fs::read_to_string(&in_place)?)?;
        let output_value: serde_json::Value = serde_json::from_str(&fs::read_to_string(&output)?)?;
        assert_eq!(in_place_value["secret"], "decrypted:in-place");
        assert_eq!(output_value["secret"], "decrypted:template");
        assert_eq!(Fixture::mode(&in_place)?, 0o600);
        assert_eq!(Fixture::mode(&output)?, 0o600);

        project.finish()?;
        assert_eq!(fs::read_to_string(&in_place)?, original);
        assert!(!output.exists());
        assert_eq!(Fixture::mode(&in_place)?, 0o640);
        assert_eq!(fixture.journals(), 0);
        Ok(())
    }

    #[test]
    fn drop_restores_rendered_files() -> Result<()> {
        let fixture = Fixture::new()?;
        let (in_place, original) = fixture.sealed("application.conf", "in-place")?;
        let profile = fixture.profile(&Config::default().in_place(&in_place))?;
        {
            let mut project = fixture.open()?;
            project.render_echo(&profile, false)?;
            assert_ne!(fs::read_to_string(&in_place)?, original);
        }
        assert_eq!(fs::read_to_string(&in_place)?, original);
        assert_eq!(fixture.journals(), 0);
        Ok(())
    }

    #[test]
    fn generated_files_are_removed_or_restored() -> Result<()> {
        let fixture = Fixture::new()?;
        let created = fixture.path("created.secret");
        let existing = fixture.path("existing.secret");
        fs::write(&existing, "original")?;
        let profile = fixture.profile(
            &Config::default()
                .generated(&created, "created plaintext")
                .generated(&existing, "replacement plaintext"),
        )?;

        let mut project = fixture.open()?;
        let refused = project
            .plan(&profile, false)
            .err()
            .context("an existing file was accepted")?;
        assert!(refused.to_string().contains("--force"), "{refused}");
        project.render_echo(&profile, true)?;
        assert_eq!(fs::read_to_string(&created)?, "created plaintext");
        assert_eq!(fs::read_to_string(&existing)?, "replacement plaintext");

        project.finish()?;
        assert!(!created.exists());
        assert_eq!(fs::read_to_string(&existing)?, "original");
        Ok(())
    }

    #[test]
    fn the_config_directory_is_the_base_of_relative_paths() -> Result<()> {
        let fixture = Fixture::new()?;
        let profile = fixture.profile(&Config::default().generated(Path::new("./nested/generated.secret"), "text"))?;
        let mut project = fixture.open()?;
        project.render_echo(&profile, false)?;
        let output = fixture.path("nested/generated.secret");
        assert_eq!(fs::read_to_string(&output)?, "text");
        assert_eq!(Fixture::mode(&fixture.path("nested"))?, 0o700);

        project.finish()?;
        assert!(!output.exists());
        assert!(
            !fixture.path("nested").exists(),
            "a directory made for the file was left"
        );
        Ok(())
    }

    #[test]
    fn force_restores_an_existing_template_output() -> Result<()> {
        let fixture = Fixture::new()?;
        let (template, _) = fixture.sealed("credentials.json.sealed", "template")?;
        let output = fixture.path("credentials.json");
        fs::write(&output, b"existing output\n")?;
        let profile = fixture.profile(&Config::default().template(&output, &template))?;

        let mut project = fixture.open()?;
        assert!(project.plan(&profile, false).is_err());
        project.render_echo(&profile, true)?;
        assert_ne!(fs::read(&output)?, b"existing output\n");

        project.finish()?;
        assert_eq!(fs::read(&output)?, b"existing output\n");
        Ok(())
    }

    #[test]
    fn rejects_a_template_source_shared_by_multiple_outputs() -> Result<()> {
        let fixture = Fixture::new()?;
        let (source, _) = fixture.sealed("shared.json.sealed", "value")?;
        let config = Config::default()
            .template(&fixture.path("first.json"), &source)
            .template(&fixture.path("second.json"), &source);
        let error = fixture
            .open()?
            .plan(&fixture.profile(&config)?, false)
            .err()
            .context("a shared template was accepted")?;
        assert!(error.to_string().contains("more than one output"), "{error}");
        Ok(())
    }

    #[test]
    fn the_same_file_under_two_spellings_is_configured_twice() -> Result<()> {
        let fixture = Fixture::new()?;
        let (in_place, _) = fixture.sealed("application.conf", "value")?;
        let config = Config::default()
            .in_place(&in_place)
            .in_place(Path::new("./application.conf"));
        let error = fixture
            .open()?
            .plan(&fixture.profile(&config)?, false)
            .err()
            .context("one file was accepted twice")?;
        assert!(error.to_string().contains("more than once"), "{error}");

        let output = fixture.path("out.txt");
        let twice = Config::default()
            .generated(&output, "a")
            .generated(Path::new("out.txt"), "b");
        let error = fixture
            .open()?
            .plan(&fixture.profile(&twice)?, false)
            .err()
            .context("one output was accepted twice")?;
        assert!(error.to_string().contains("more than once"), "{error}");
        Ok(())
    }

    #[test]
    fn sealing_rejects_paths_owned_by_multiple_keys() -> Result<()> {
        let fixture = Fixture::new()?;
        let source = fixture.path("shared.json");
        fs::write(&source, serde_json::json!({ "token": "plaintext" }).to_string())?;
        let config = Config::default()
            .in_place(&source)
            .template(&fixture.path("rendered.json"), &source);
        let profile = fixture.profile(&config)?;

        let project = fixture.open()?;
        let file = Location::try_from(source.display().to_string())?;
        let error = project
            .seal_value(
                &profile.sealed,
                &file,
                "plaintext",
                &Session::default(),
                &Sources::default(),
                &Policy::default(),
            )
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("also configured as an output"),
            "{error:#}"
        );
        Ok(())
    }

    #[test]
    fn restores_files_after_a_failed_decryption() -> Result<()> {
        let fixture = Fixture::new()?;
        let (first, first_original) = fixture.sealed("first.conf", "first")?;
        let (second, second_original) = fixture.sealed("second.conf", "second")?;
        let profile = fixture.profile(&Config::default().in_place(&first).in_place(&second))?;

        let mut project = fixture.open()?;
        let plan = project.plan(&profile, false)?.with_contents()?;
        let mut calls = 0;
        let error = project
            .render_with(
                plan,
                |_, document| {
                    calls += 1;
                    if calls == 2 {
                        anyhow::bail!("simulated decryption failure");
                    }
                    document.unseal_by_echo()
                },
                || false,
            )
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("simulated decryption failure"),
            "{error:#}"
        );
        // Nothing was written, because the second document did not open.
        assert_eq!(fs::read_to_string(&first)?, first_original);
        assert_eq!(fs::read_to_string(&second)?, second_original);
        assert_eq!(fixture.journals(), 0);

        project.finish()?;
        assert_eq!(fs::read_to_string(&first)?, first_original);
        assert_eq!(fs::read_to_string(&second)?, second_original);
        Ok(())
    }

    #[test]
    fn each_file_carries_its_own_key() -> Result<()> {
        let fixture = Fixture::new()?;
        let (first, _) = fixture.sealed("first.conf", "first")?;
        let (second, _) = fixture.sealed("second.conf", "second")?;
        let password = "secret.argon2id.xchacha20.poly1305.gcp.secret = \"projects/example/secrets/password-key\"";
        let (third, _) = fixture.sealed("third.conf", "third")?;
        let config = Config::default()
            .in_place(&first)
            .in_place(&second)
            .in_place_with(&third, password);
        let profile = fixture.profile(&config)?;

        let mut project = fixture.open()?;
        let plan = project.plan(&profile, false)?.with_contents()?;
        let mut keys = Vec::new();
        project.render_with(
            plan,
            |sealing, document| {
                keys.push((sealing.algorithm(), format!("{sealing:?}")));
                document.unseal_by_echo()
            },
            || false,
        )?;

        assert_eq!(keys.len(), 3);
        assert_ne!(keys[0].1, keys[1].1);
        let algorithms: Vec<_> = keys.iter().map(|(algorithm, _)| *algorithm).collect();
        assert_eq!(algorithms, [Algorithm::Ssh, Algorithm::Ssh, Algorithm::Argon2id]);
        project.finish()
    }

    #[test]
    fn does_not_clobber_a_template_output_created_after_validation() -> Result<()> {
        let fixture = Fixture::new()?;
        let (template, _) = fixture.sealed("credentials.json.sealed", "template")?;
        let output = fixture.path("credentials.json");
        let profile = fixture.profile(&Config::default().template(&output, &template))?;

        let mut project = fixture.open()?;
        let plan = project.plan(&profile, false)?.with_contents()?;
        fs::write(&output, "created concurrently")?;

        assert!(project
            .render_with(plan, |_, document| document.unseal_by_echo(), || false)
            .is_err());
        project.finish()?;
        assert_eq!(fs::read_to_string(&output)?, "created concurrently");
        Ok(())
    }

    #[test]
    fn rejects_paths_that_escape_symlinks_and_non_files() -> Result<()> {
        let fixture = Fixture::new()?;
        let base = fixture.path("project");
        fs::create_dir(&base)?;
        let project = Project::open(&base, Some(Setup::without_guard(fixture.state())))?;
        let plan_error = |config: Config| -> Result<String> {
            let profile = Manifest::of(&config.text(), &base)?.select("default")?.profile;
            let error = project.plan(&profile, true).err().context("the path was accepted")?;
            Ok(error.to_string())
        };

        let outside = fixture.path("outside.json");
        fs::write(&outside, "{}\n")?;
        let error = plan_error(Config::default().in_place(&outside))?;
        assert!(error.contains("escapes"), "{error}");
        let error = plan_error(Config::default().generated(Path::new("../escaped.txt"), "text"))?;
        assert!(error.contains("escapes"), "{error}");

        let real = base.join("real.json");
        fs::write(&real, "{}\n")?;
        std::os::unix::fs::symlink(&real, base.join("link.json"))?;
        let error = plan_error(Config::default().in_place(Path::new("./link.json")))?;
        assert!(error.contains("symbolic link"), "{error}");
        let error = plan_error(Config::default().generated(Path::new("./link.json"), "text"))?;
        assert!(error.contains("symbolic link"), "{error}");

        fs::create_dir(base.join("folder.json"))?;
        let error = plan_error(Config::default().in_place(Path::new("./folder.json")))?;
        assert!(error.contains("not a regular file"), "{error}");

        // A directory that is a link out of the project takes the output with it.
        std::os::unix::fs::symlink(fixture.directory.path(), base.join("up"))?;
        let error = plan_error(Config::default().generated(Path::new("./up/escaped.txt"), "text"))?;
        assert!(error.contains("escapes"), "{error}");
        Ok(())
    }

    #[test]
    fn cancellation_and_invalid_bytes_do_not_replace_the_sealed_file() -> Result<()> {
        let fixture = Fixture::new()?;
        let source = fixture.path("application.json");
        let original = serde_json::json!({ "token": Fixture::marker("value") }).to_string();
        fs::write(&source, &original)?;
        let config = Config::default().in_place_with(
            &source,
            "secret.argon2id.xchacha20.poly1305.literal.literal = \"local-passphrase\"",
        );
        let profile = fixture.profile(&config)?;
        let (sources, policy) = (Sources::default(), Policy::default());
        let mut session = Session::default();
        let mut project = fixture.open()?;

        let plan =
            project
                .plan(&profile, true)?
                .resolve(&mut session.keyring, &sources, &policy, fixture.directory.path())?;
        let error = project.render(plan, &mut session, || true).unwrap_err();
        assert!(error.to_string().contains("Interrupted"), "{error}");
        assert_eq!(fs::read_to_string(&source)?, original);

        fs::write(&source, [0xff, 0xfe, 0xfd])?;
        let plan =
            project
                .plan(&profile, true)?
                .resolve(&mut session.keyring, &sources, &policy, fixture.directory.path())?;
        let error = project.render(plan, &mut session, || false).unwrap_err();
        assert!(format!("{error:#}").contains("not valid UTF-8"), "{error:#}");
        assert_eq!(fs::read(&source)?, [0xff, 0xfe, 0xfd]);
        assert_eq!(fixture.journals(), 0);
        project.finish()
    }

    /// Sealing, rendering, and restoring with a real key, from the config to the
    /// file and back.
    #[test]
    fn a_document_is_sealed_in_place_rendered_and_restored() -> Result<()> {
        let fixture = Fixture::new()?;
        let source = fixture.path("application.json");
        fs::write(
            &source,
            serde_json::json!({ "database": { "password": "hunter2" }, "port": 5432 }).to_string(),
        )?;
        fs::set_permissions(&source, fs::Permissions::from_mode(0o644))?;
        let config = Config::default().in_place_with(
            &source,
            "secret.argon2id.xchacha20.poly1305.literal.literal = \"local-passphrase\"",
        );
        let profile = fixture.profile(&config)?;
        let file = Location::try_from(source.display().to_string())?;
        let (sources, policy) = (Sources::default(), Policy::default());
        let mut session = Session::default();

        let mut project = fixture.open()?;
        let edit = sealed::Edit::Seal("/database/password".parse()?);
        let marker = project.seal_path(&profile.sealed, &file, &edit, &mut session, &sources, &policy)?;
        assert_eq!(marker.visible_algorithm(), Some(Algorithm::Argon2id));
        let sealed = fs::read_to_string(&source)?;
        assert!(sealed.contains(&marker.to_string()), "{sealed}");
        assert!(!sealed.contains("hunter2"), "{sealed}");
        assert_eq!(Fixture::mode(&source)?, 0o644);
        let again = project
            .seal_path(&profile.sealed, &file, &edit, &mut session, &sources, &policy)
            .unwrap_err();
        assert!(again.to_string().contains("already contains a sealed value"), "{again}");

        let other = project.seal_value(&profile.sealed, &file, "another", &session, &sources, &policy)?;
        assert_ne!(other, marker);
        let missing = Location::try_from("./unknown.json".to_string())?;
        let error = project
            .seal_value(&profile.sealed, &missing, "another", &session, &sources, &policy)
            .unwrap_err();
        assert!(error.to_string().contains("not configured"), "{error}");

        let plan = project.plan(&profile, false)?.resolve(
            &mut session.keyring,
            &sources,
            &policy,
            fixture.directory.path(),
        )?;
        project.render(plan, &mut session, || false)?;
        let rendered: serde_json::Value = serde_json::from_str(&fs::read_to_string(&source)?)?;
        assert_eq!(rendered["database"]["password"], "hunter2");
        assert_eq!(rendered["port"], 5432);
        assert_eq!(Fixture::mode(&source)?, 0o600);

        project.finish()?;
        assert_eq!(fs::read_to_string(&source)?, sealed);
        assert_eq!(Fixture::mode(&source)?, 0o644);
        Ok(())
    }

    #[test]
    fn generated_output_is_private_and_conflicts_with_a_sealed_path() -> Result<()> {
        let fixture = Fixture::new()?;
        let (source, _) = fixture.sealed("application.json", "value")?;
        let mut project = fixture.open()?;
        let conflicting = Config::default().in_place(&source).generated(&source, "text");
        let error = project
            .plan(&fixture.profile(&conflicting)?, true)
            .err()
            .context("a generated file on a sealed path was accepted")?;
        assert!(error.to_string().contains("conflicts"), "{error}");

        let output = fixture.path("secret.txt");
        project.render_echo(
            &fixture.profile(&Config::default().generated(&output, "hidden"))?,
            false,
        )?;
        assert_eq!(Fixture::mode(&output)?, 0o600);
        project.finish()?;
        assert!(!output.exists());
        Ok(())
    }

    #[test]
    fn rejects_hard_linked_sealed_files() -> Result<()> {
        let fixture = Fixture::new()?;
        let (in_place, _) = fixture.sealed("application.conf", "value")?;
        fs::hard_link(&in_place, fixture.path("application-alias.conf"))?;
        let error = fixture
            .open()?
            .plan(&fixture.profile(&Config::default().in_place(&in_place))?, false)
            .err()
            .context("a hard-linked sealed file was accepted")?;
        assert!(error.to_string().contains("hard-link aliases"), "{error}");
        Ok(())
    }

    #[test]
    fn opening_a_project_removes_partial_secret_files() -> Result<()> {
        let fixture = Fixture::new()?;
        let partial = fixture.path(".secenv-partial-deadbeef");
        fs::write(&partial, "plaintext-secret")?;
        let _project = fixture.open()?;
        assert!(!partial.exists());
        Ok(())
    }

    #[test]
    fn cleanup_scrubs_plaintext_before_unlinking() -> Result<()> {
        let fixture = Fixture::new()?;
        let output = fixture.path("secret.txt");
        let profile = fixture.profile(&Config::default().generated(&output, "plaintext-secret"))?;
        let mut project = fixture.open()?;
        project.render_echo(&profile, false)?;
        let alias = fixture.path("secret-alias.txt");
        fs::hard_link(&output, &alias)?;
        let held = fs::File::open(&output)?;

        project.finish()?;
        assert!(!output.exists());
        let remaining = Fixture::read_through(held)?;
        assert!(!Fixture::holds(&remaining, "plaintext-secret"), "{remaining:?}");
        let alias_bytes = fs::read(&alias)?;
        assert!(!Fixture::holds(&alias_bytes, "plaintext-secret"), "{alias_bytes:?}");
        Ok(())
    }

    /// A tool that saves by rename puts a new inode at the path. Both inodes hold
    /// the secret, and neither may survive.
    #[test]
    fn cleanup_removes_a_file_that_the_command_replaced() -> Result<()> {
        let fixture = Fixture::new()?;
        let output = fixture.path("secret.txt");
        let profile = fixture.profile(&Config::default().generated(&output, "plaintext-secret"))?;
        let mut project = fixture.open()?;
        project.render_echo(&profile, false)?;

        let first_inode = fixture.path("first-inode.txt");
        fs::hard_link(&output, &first_inode)?;
        let copy = fixture.path("copy.tmp");
        fs::copy(&output, &copy)?;
        let replacement = fs::File::open(&copy)?;
        fs::rename(&copy, &output)?;

        project.finish()?;
        assert!(!output.exists());
        assert!(!Fixture::holds(&fs::read(&first_inode)?, "plaintext-secret"));
        assert!(!Fixture::holds(
            &Fixture::read_through(replacement)?,
            "plaintext-secret"
        ));
        Ok(())
    }

    #[test]
    fn cleanup_scrubs_a_rendered_file_that_the_command_renamed() -> Result<()> {
        let fixture = Fixture::new()?;
        let output = fixture.path("secret.txt");
        let moved = fixture.path("moved.txt");
        let profile = fixture.profile(&Config::default().generated(&output, "plaintext-secret"))?;
        let mut project = fixture.open()?;
        project.render_echo(&profile, false)?;
        fs::rename(&output, &moved)?;

        project.finish()?;
        assert!(!output.exists());
        assert!(!Fixture::holds(&fs::read(&moved)?, "plaintext-secret"));
        Ok(())
    }

    #[test]
    fn an_in_place_file_that_the_command_replaced_is_restored_and_scrubbed() -> Result<()> {
        let fixture = Fixture::new()?;
        let (in_place, original) = fixture.sealed("application.conf", "value")?;
        let profile = fixture.profile(&Config::default().in_place(&in_place))?;
        let mut project = fixture.open()?;
        project.render_echo(&profile, false)?;
        assert!(fs::read_to_string(&in_place)?.contains("decrypted:value"));

        let rendered = fs::File::open(&in_place)?;
        let copy = fixture.path("copy.tmp");
        fs::copy(&in_place, &copy)?;
        let replacement = fs::File::open(&copy)?;
        fs::rename(&copy, &in_place)?;

        project.finish()?;
        assert_eq!(fs::read_to_string(&in_place)?, original);
        assert!(!Fixture::holds(&Fixture::read_through(rendered)?, "decrypted:value"));
        assert!(!Fixture::holds(&Fixture::read_through(replacement)?, "decrypted:value"));
        Ok(())
    }

    /// A killed run undoes nothing. The next run finds its journal and does.
    #[test]
    fn the_next_run_undoes_a_run_that_was_killed() -> Result<()> {
        let fixture = Fixture::new()?;
        let (in_place, original) = fixture.sealed("application.conf", "value")?;
        let created = fixture.path("nested/created.txt");
        let existing = fixture.path("existing.txt");
        fs::write(&existing, "original")?;
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o640))?;
        let profile = fixture.profile(
            &Config::default()
                .in_place(&in_place)
                .generated(&created, "created plaintext")
                .generated(&existing, "replacement plaintext"),
        )?;

        let mut killed = fixture.open()?;
        killed.render_echo(&profile, true)?;
        killed.abandon();
        assert!(fs::read_to_string(&in_place)?.contains("decrypted:value"));
        assert_eq!(fs::read_to_string(&created)?, "created plaintext");
        assert_eq!(fs::read_to_string(&existing)?, "replacement plaintext");
        assert_eq!(fixture.journals(), 1);

        let mut next = fixture.open()?;
        assert_eq!(fs::read_to_string(&in_place)?, original);
        assert!(!created.exists());
        assert_eq!(fs::read_to_string(&existing)?, "original");
        assert_eq!(Fixture::mode(&existing)?, 0o640);
        assert_eq!(fixture.journals(), 0);

        // The leftover is gone, so it cannot be taken for a file the user owns.
        next.render_echo(
            &fixture.profile(&Config::default().generated(&created, "created plaintext"))?,
            false,
        )?;
        next.finish()?;
        assert!(!created.exists());
        Ok(())
    }

    #[test]
    fn a_journal_that_cannot_be_undone_does_not_hold_up_the_others() -> Result<()> {
        let fixture = Fixture::new()?;
        let stuck = fixture.path("stuck.txt");
        let other = fixture.path("other.txt");
        let mut first = fixture.open()?;
        let mut second = fixture.open()?;
        first.render_echo(
            &fixture.profile(&Config::default().generated(&stuck, "first secret"))?,
            false,
        )?;
        second.render_echo(
            &fixture.profile(&Config::default().generated(&other, "second secret"))?,
            false,
        )?;
        first.abandon();
        second.abandon();
        // A directory cannot be removed the way a file is.
        fs::remove_file(&stuck)?;
        fs::create_dir(&stuck)?;

        let _next = fixture.open()?;
        assert!(!other.exists(), "a journal behind the stuck one was not undone");
        assert!(stuck.is_dir());
        assert_eq!(fixture.journals(), 1);
        Ok(())
    }

    /// A cleanup that fails keeps the journal, so the guard or the next run tries
    /// again. A cleanup that is dropped after that does not report twice.
    #[test]
    fn a_failed_cleanup_keeps_the_journal() -> Result<()> {
        let fixture = Fixture::new()?;
        let stuck = fixture.path("stuck.txt");
        let other = fixture.path("other.txt");
        let profile = fixture.profile(
            &Config::default()
                .generated(&other, "second secret")
                .generated(&stuck, "first secret"),
        )?;
        let mut project = fixture.open()?;
        project.render_echo(&profile, false)?;
        fs::remove_file(&stuck)?;
        fs::create_dir(&stuck)?;

        let error = project.finish().unwrap_err();
        assert!(error.to_string().contains("Failed to restore"), "{error}");
        assert!(!other.exists(), "the file beside the stuck one was not removed");
        assert_eq!(fixture.journals(), 1);

        fs::remove_dir(&stuck)?;
        let _next = fixture.open()?;
        assert_eq!(fixture.journals(), 0);
        Ok(())
    }

    /// The journal goes by path. It cannot follow a directory that was moved, and
    /// it must not stay forever for one that was deleted.
    #[test]
    fn a_journal_for_a_directory_that_is_gone_is_given_up() -> Result<()> {
        let fixture = Fixture::new()?;
        let output = fixture.path("nested/secret.txt");
        let mut killed = fixture.open()?;
        killed.render_echo(
            &fixture.profile(&Config::default().generated(&output, "plaintext-secret"))?,
            false,
        )?;
        killed.abandon();
        fs::remove_dir_all(fixture.path("nested"))?;

        let _next = fixture.open()?;
        assert_eq!(fixture.journals(), 0);
        Ok(())
    }

    /// With `--force`, a second run would take the first run's secret for the
    /// original file and put it back at the end.
    #[test]
    fn a_path_that_another_run_rendered_is_refused() -> Result<()> {
        let fixture = Fixture::new()?;
        let output = fixture.path("secret.txt");
        let mut first = fixture.open()?;
        first.render_echo(
            &fixture.profile(&Config::default().generated(&output, "first secret"))?,
            false,
        )?;

        let mut second = fixture.open()?;
        let error = second
            .render_echo(
                &fixture.profile(&Config::default().generated(&output, "second secret"))?,
                true,
            )
            .unwrap_err();
        assert!(format!("{error:#}").contains("another secenv run"), "{error:#}");
        second.finish()?;
        assert_eq!(fs::read_to_string(&output)?, "first secret");

        first.finish()?;
        assert!(!output.exists());
        Ok(())
    }

    /// Runs of one user in one directory, at the same time. A run used to scrub
    /// the half-written file of another one, whose document then came out as
    /// zeros or not at all.
    #[test]
    fn runs_in_one_directory_do_not_destroy_each_others_files() -> Result<()> {
        let fixture = Fixture::new()?;
        std::thread::scope(|scope| {
            let runs: Vec<_> = (0..4)
                .map(|run| {
                    let fixture = &fixture;
                    scope.spawn(move || -> Result<()> {
                        let (in_place, original) = fixture.sealed(&format!("application-{run}.conf"), "value")?;
                        let generated = fixture.path(&format!("generated-{run}.txt"));
                        let profile = fixture.profile(
                            &Config::default()
                                .in_place(&in_place)
                                .generated(&generated, "generated plaintext"),
                        )?;
                        for _ in 0..40 {
                            let mut project = fixture.open()?;
                            project.render_echo(&profile, false)?;
                            let rendered = fs::read_to_string(&in_place)?;
                            anyhow::ensure!(rendered.contains("decrypted:value"), "rendered {rendered:?}");
                            anyhow::ensure!(fs::read_to_string(&generated)? == "generated plaintext");
                            project.finish()?;
                            anyhow::ensure!(fs::read_to_string(&in_place)? == original, "the original was lost");
                            anyhow::ensure!(!generated.exists());
                        }
                        Ok(())
                    })
                })
                .collect();
            runs.into_iter().try_for_each(|run| run.join().expect("a run panicked"))
        })?;
        assert_eq!(fixture.journals(), 0);
        Ok(())
    }

    #[test]
    fn rendering_is_refused_without_a_state_directory() -> Result<()> {
        let fixture = Fixture::new()?;
        let output = fixture.path("secret.txt");
        let mut project = Project::open(fixture.directory.path(), None)?;
        let error = project
            .render_echo(
                &fixture.profile(&Config::default().generated(&output, "plaintext-secret"))?,
                false,
            )
            .unwrap_err();
        assert!(format!("{error:#}").contains("state directory"), "{error:#}");
        assert!(!output.exists());
        Ok(())
    }

    #[test]
    fn refuses_a_world_writable_project_directory() -> Result<()> {
        let fixture = Fixture::new()?;
        fs::set_permissions(fixture.directory.path(), fs::Permissions::from_mode(0o777))?;
        let error = fixture
            .open()
            .err()
            .context("a world-writable directory was accepted")?;
        assert!(error.to_string().contains("world-writable"), "{error}");
        Ok(())
    }
}
