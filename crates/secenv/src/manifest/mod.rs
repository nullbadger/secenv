//! The config file. It is read into types that hold only what secenv can act
//! on: a name is a valid name, visible marker algorithms match their secrets,
//! and an entry has one kind of content. An encrypted inner marker can be
//! checked only after the profile password opens its envelope.

mod content;
mod edit;
mod node;
mod profile;
pub(crate) mod sealed;
mod secret;

pub(crate) use self::{
    content::{Content, Location, Variable},
    profile::Profile,
    secret::Sealing,
};
use {
    crate::environment::SourceName,
    anyhow::{Context, Result},
    serde::Deserialize,
    std::{
        collections::HashMap,
        path::{Path, PathBuf},
    },
    zeroize::Zeroizing,
};

/// No secret value, env file, or provider answer is larger than this.
pub(crate) const MAX_SECRET_BYTES: usize = 16 * 1024 * 1024;

/// The `version` of a config: the secenv release it was written for.
#[derive(Debug, Deserialize)]
#[serde(try_from = "String")]
struct Version(semver::Version);

impl TryFrom<String> for Version {
    type Error = anyhow::Error;

    fn try_from(text: String) -> Result<Self> {
        semver::Version::parse(&text)
            .map(Self)
            .ok()
            .context("`version` must be a release number such as 0.4.0")
    }
}

impl Version {
    /// A config needs a CLI of its own major version that is not older than it.
    fn ensure_supported_by(&self, cli: &semver::Version) -> Result<()> {
        let config = &self.0;
        if config.major != cli.major {
            anyhow::bail!("Config version {config} is incompatible with CLI version {cli}. Major version mismatch.");
        }
        if config > cli {
            anyhow::bail!("Config version {config} is newer than CLI version {cli}. Please upgrade the CLI.");
        }
        Ok(())
    }
}

/// The top level of the file. Other keys are helper sections that
/// substitutions refer to.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
struct Document {
    version: Version,
    #[serde(default)]
    profiles: HashMap<String, Profile>,
}

/// A config that was loaded, with the directory its paths are relative to.
#[derive(Debug)]
pub(crate) struct Manifest {
    directory: PathBuf,
    profiles: HashMap<String, Profile>,
}

/// The profile a command works on.
#[derive(Debug)]
pub(crate) struct Selected {
    pub(crate) name: String,
    pub(crate) profile: Profile,
    /// The directory of the config. Relative paths start here, and rendered
    /// files stay below it.
    pub(crate) directory: PathBuf,
}

impl Manifest {
    /// What `secenv init` writes.
    const EXAMPLE: &'static str = include_str!("example.json");

    pub(crate) fn load(source: &Path) -> Result<Self> {
        let directory = source
            .parent()
            .map(PathBuf::from)
            .with_context(|| format!("Config file '{}' has no parent directory", source.display()))?;
        Self::refuse_writable_by_others(source)?;
        let text = Zeroizing::new(
            std::fs::read_to_string(source)
                .with_context(|| format!("Failed to read config file: {}", source.display()))?,
        );
        Self::parse(&text, directory).with_context(|| format!("Invalid config file: {}", source.display()))
    }

    fn parse(text: &str, directory: PathBuf) -> Result<Self> {
        // The parser's own errors may quote input, including secret material.
        let root = node::Node::parse(text)
            .ok()
            .context("The file is not valid HOCON or JSON")?;
        if let Some(misplaced) = Profile::FIELDS.into_iter().find(|field| root.has(field)) {
            anyhow::bail!(
                "`{misplaced}` has no effect at the top level. It belongs to a profile: profiles.<name>.{misplaced}"
            );
        }
        let document = Document::deserialize(root).map_err(|error| anyhow::anyhow!(error.to_string()))?;
        Self::ensure_supported(&document.version)?;
        Ok(Self {
            directory,
            profiles: document.profiles,
        })
    }

    fn ensure_supported(version: &Version) -> Result<()> {
        // Local development builds are 0.0.0 and must still load example configs.
        if cfg!(debug_assertions) && env!("CARGO_PKG_VERSION") == "0.0.0" {
            return Ok(());
        }
        let cli = semver::Version::parse(env!("CARGO_PKG_VERSION")).context("Failed to parse CLI version")?;
        version.ensure_supported_by(&cli)
    }

    /// Refuse a config another user can rewrite. Ciphertext and key paths in a
    /// writable file are not a trust boundary.
    pub(crate) fn refuse_writable_by_others(source: &Path) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = std::fs::metadata(source)
                .with_context(|| format!("Failed to read config file: {}", source.display()))?
                .mode();
            if mode & 0o022 != 0 {
                anyhow::bail!(
                    "Config file '{}' is group- or world-writable (mode {:04o}). Refusing to load it.",
                    source.display(),
                    mode & 0o777
                );
            }
        }
        #[cfg(not(unix))]
        let _ = source;
        Ok(())
    }

    /// Every variable that any profile reads key material from. All of them are
    /// kept from the command, whichever profile runs.
    pub(crate) fn source_variables(&self) -> impl Iterator<Item = &SourceName> {
        self.profiles.values().flat_map(Profile::source_variables)
    }

    pub(crate) fn select(mut self, name: &str) -> Result<Selected> {
        let profile = self
            .profiles
            .remove(name)
            .with_context(|| format!("Profile '{name}' not found in config"))?;
        Ok(Selected {
            name: name.to_string(),
            profile,
            directory: self.directory,
        })
    }

    pub(crate) fn profile(&self, name: &str) -> Result<&Profile> {
        self.profiles
            .get(name)
            .with_context(|| format!("Profile '{name}' not found in config"))
    }

    pub(crate) fn other_sources<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Location> {
        self.profiles
            .iter()
            .filter(move |(other, _)| other.as_str() != name)
            .flat_map(|(_, profile)| {
                profile
                    .sealed
                    .files
                    .keys()
                    .chain(profile.sealed.templates.values().map(|template| &template.source))
            })
    }

    pub(crate) fn from_snapshot(text: &str, directory: &Path) -> Result<Self> {
        Self::parse(text, directory.to_path_buf())
    }

    /// An example config for the release that writes it.
    pub(crate) fn example() -> String {
        Self::EXAMPLE.replace("@VERSION@", env!("CARGO_PKG_VERSION"))
    }
}

#[cfg(test)]
mod tests;
