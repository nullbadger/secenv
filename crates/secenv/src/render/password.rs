//! A profile password change is prepared in memory, then published with the
//! config last. The ordinary recovery guard can undo an interrupted batch.

use {
    super::{Absolute, Document, Original, Project, Setup, Storage},
    crate::{
        auth::change::{Action, Change, Input},
        manifest::Manifest,
    },
    anyhow::{Context, Result},
    std::{
        fs::{File, Permissions},
        path::Path,
    },
    zeroize::Zeroizing,
};

struct Snapshot {
    path: Absolute,
    contents: Original,
    permissions: Permissions,
    _lock: File,
}

impl Snapshot {
    fn read(path: Absolute) -> Result<Self> {
        let (bytes, permissions) = Storage::read_original(&path)?;
        let contents = Original::new(bytes);
        let file = File::open(&*path)?;
        file.try_lock()
            .with_context(|| format!("Cannot lock '{}' for password update", path.display()))?;
        Ok(Self {
            path,
            contents,
            permissions,
            _lock: file,
        })
    }

    fn text(&self) -> Result<&str> {
        std::str::from_utf8(self.contents.as_bytes()).context("Password update requires UTF-8 input")
    }

    fn publish(self, project: &mut Project, replacement: &str) -> Result<()> {
        if replacement.len() > Document::MAX_BYTES {
            anyhow::bail!("Updated file '{}' exceeds the byte limit", self.path.display());
        }
        let (current, permissions) = Storage::read_original(&self.path)?;
        if self.contents.as_bytes() != Zeroizing::new(current).as_slice() || permissions != self.permissions {
            anyhow::bail!("File '{}' changed during password update", self.path.display());
        }
        project
            .restorer
            .replace(self.path, self.contents, replacement.as_bytes(), permissions)
    }
}

impl Project {
    pub(crate) fn change_password(config: &Path, name: &str, action: Action, input: Input) -> Result<()> {
        let directory = config.parent().context("Missing config directory")?.canonicalize()?;
        let path = directory.join(config.file_name().context("Missing config filename")?);
        Manifest::refuse_writable_by_others(&path)?;
        let config = Snapshot::read(Absolute::try_from(path)?)?;
        let manifest = Manifest::from_snapshot(config.text()?, &directory)?;
        let profile = manifest.profile(name)?;
        let change = Change::authorize(&profile.auth, name, action, input)?;
        let updated = manifest.edit_password(config.text()?, name, &change)?;
        if updated.len() > Document::MAX_BYTES {
            anyhow::bail!("Updated config exceeds the byte limit");
        }
        let mut project = Self::open(&directory, Some(Setup::from_environment()?))?;
        let documents = project.plan_documents(&profile.sealed, true)?;
        if documents.claims(&config.path) {
            anyhow::bail!("The config cannot also be a sealed document or template output");
        }
        let others = manifest
            .other_sources(name)
            .map(|location| {
                let path = location.resolve(&directory);
                path.canonicalize().unwrap_or(path)
            })
            .collect::<std::collections::HashSet<_>>();
        let mut changes = Vec::new();
        let sources = documents
            .in_place
            .into_iter()
            .map(|file| (file.path, file.secret))
            .chain(
                documents
                    .templates
                    .into_iter()
                    .map(|template| (template.source, template.secret)),
            );
        for (path, secret) in sources {
            if others.contains(&*path) {
                anyhow::bail!(
                    "Sealed source '{}' is shared by another profile; give it a separate source first",
                    path.display()
                );
            }
            let source = Snapshot::read(path)?;
            let replacement = Document::reprotect(source.text()?, &change, secret.algorithm())
                .with_context(|| format!("Failed to update sealed source '{}'", source.path.display()))?;
            if source.contents.as_bytes() != replacement.as_bytes() {
                changes.push((source, replacement));
            }
        }
        drop(change);
        changes.push((config, updated));
        for (source, replacement) in changes {
            source.publish(&mut project, &replacement)?;
        }
        project.restorer.commit()?;
        project.finished = true;
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_late_config_edit_aborts_and_rolls_back_the_published_document() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let base = directory.path().canonicalize()?;
        let config = base.join("secenv.conf");
        let source = base.join("source.json");
        let state = base.join("state");
        std::fs::write(&config, "old config")?;
        std::fs::write(&source, "original marker")?;
        let snapshot = Snapshot::read(Absolute::try_from(config.clone())?)?;
        let mut project = Project::open(&base, Some(Setup::without_guard(state.clone())))?;
        Snapshot::read(Absolute::try_from(source.clone())?)?.publish(&mut project, "replacement marker")?;
        assert_eq!(std::fs::read_to_string(&source)?, "replacement marker");
        std::fs::write(&config, "operator edit")?;
        assert!(snapshot.publish(&mut project, "new config").is_err());
        drop(project);
        assert_eq!(std::fs::read_to_string(&config)?, "operator edit");
        assert_eq!(std::fs::read_to_string(&source)?, "original marker");
        assert_eq!(std::fs::read_dir(state)?.count(), 0);
        Ok(())
    }
}
