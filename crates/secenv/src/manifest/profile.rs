//! One profile: its gate, its variables, and the files it renders.

use {
    super::{
        content::{Content, Location, Variable},
        sealed,
    },
    crate::{
        auth,
        environment::{Name, Pattern, Policy, SourceName, Sources},
        provider::{aws, gcp},
    },
    anyhow::{Context, Result},
    serde::Deserialize,
    std::{collections::HashMap, path::Path},
    zeroize::Zeroizing,
};

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) struct Profile {
    /// What the person has to prove before the profile is unlocked or sealed.
    /// The default asks for nothing.
    #[serde(default)]
    pub(crate) auth: auth::Requirements,

    #[serde(default)]
    pub(crate) sealed: sealed::Files,

    /// Output path to content. The file exists only while the command runs.
    #[serde(default)]
    pub(crate) files: HashMap<Location, Content>,

    #[serde(default)]
    pub(crate) env: Env,
}

impl Profile {
    /// The keys of a profile. At the top level of a config they would have no
    /// effect.
    pub(super) const FIELDS: [&'static str; 4] = ["auth", "sealed", "files", "env"];

    pub(crate) fn renders_files(&self) -> bool {
        !self.files.is_empty() || !self.sealed.is_empty()
    }

    /// The variables this profile reads key material from.
    pub(super) fn source_variables(&self) -> impl Iterator<Item = &SourceName> {
        self.sealed
            .source_variables()
            .chain(self.files.values().filter_map(Content::source_variable))
            .chain(self.env.vars.values().filter_map(Variable::source_variable))
    }
}

/// The environment of the command.
#[derive(Debug, Default, Deserialize)]
#[serde(try_from = "EnvForm")]
pub(crate) struct Env {
    pub(crate) policy: Policy,
    pub(crate) vars: HashMap<Name, Variable>,
    /// Env files, in the order they are applied.
    pub(crate) from: Vec<Import>,
}

/// The config form. `inherit` and `keep` are two keys, and only some of their
/// combinations mean something.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
struct EnvForm {
    #[serde(default)]
    inherit: bool,
    #[serde(default)]
    keep: Vec<Pattern>,
    #[serde(default)]
    vars: HashMap<Name, Variable>,
    #[serde(default)]
    from: Vec<Import>,
}

impl TryFrom<EnvForm> for Env {
    type Error = anyhow::Error;

    fn try_from(form: EnvForm) -> Result<Self> {
        let policy = match (form.inherit, form.keep.is_empty()) {
            | (false, _) => Policy::Allowlist(form.keep),
            | (true, true) => Policy::Inherit,
            | (true, false) => anyhow::bail!(
                "`inherit = true` passes every host variable, so `keep` has nothing to add. Remove `keep`, or remove \
                 `inherit` to pass only the built-in names and the `keep` patterns"
            ),
        };
        Ok(Self {
            policy,
            vars: form.vars,
            from: form.from,
        })
    }
}

/// One `env.from` entry: text with a `NAME=value` line per variable.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Import {
    File(Location),
    Gcs(gcp::Secret),
    Aws(aws::Secret),
}

impl Import {
    pub(crate) fn read(&self, sources: &Sources, policy: &Policy, base: &Path) -> Result<Zeroizing<String>> {
        match self {
            | Self::File(location) => location.read(base).context("Failed to read env file"),
            | Self::Gcs(secret) => secret.access(sources, policy),
            | Self::Aws(secret) => secret.access(sources, policy),
        }
    }
}
