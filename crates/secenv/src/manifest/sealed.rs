//! What a profile says about sealed values: documents that hold markers, and a
//! variable that is one marker.

use {
    super::{secret::Sealing, Location},
    crate::{
        environment::{Policy, SourceName, Sources},
        sealed::Marker,
        ssh::Keyring,
    },
    anyhow::{Context, Result},
    serde::Deserialize,
    std::{collections::HashMap, path::Path},
    zeroize::Zeroizing,
};

/// The sealed documents of a profile.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) struct Files {
    /// HOCON or JSON files that are replaced by their decrypted form while the
    /// command runs, and restored afterwards.
    #[serde(default)]
    pub(crate) files: HashMap<Location, File>,

    /// Output path to sealed template. The output exists only while the command
    /// runs.
    #[serde(default)]
    pub(crate) templates: HashMap<Location, Template>,
}

impl Files {
    pub(crate) fn is_empty(&self) -> bool {
        self.files.is_empty() && self.templates.is_empty()
    }

    pub(super) fn source_variables(&self) -> impl Iterator<Item = &SourceName> {
        self.files
            .values()
            .map(|file| &file.secret)
            .chain(self.templates.values().map(|template| &template.secret))
            .filter_map(Sealing::variable)
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) struct File {
    pub(crate) secret: Sealing,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) struct Template {
    pub(crate) source: Location,
    pub(crate) secret: Sealing,
}

/// A profile variable whose value is one marker. The marker is of the algorithm
/// of its secret. It is absent until `secenv seal --env-var` has made it.
#[derive(Debug, Deserialize)]
#[serde(try_from = "ValueForm")]
pub(crate) struct Value {
    secret: Sealing,
    marker: Option<Marker>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
struct ValueForm {
    secret: Sealing,
    value: String,
}

impl TryFrom<ValueForm> for Value {
    type Error = anyhow::Error;

    /// The rejected text is not repeated. A plaintext secret in `value` is the
    /// mistake this message is for.
    fn try_from(form: ValueForm) -> Result<Self> {
        let marker = match form.value.as_str() {
            | "" => None,
            // The conversion error is shown as one line, so the cause is part of it.
            | text => Some(
                Marker::parse(text)
                    .map_err(|error| anyhow::anyhow!("`value` is not a valid sealed marker: {error:#}"))?
                    .context(
                        "`value` must be one complete ENC[<algorithm>,<base64>] marker, or empty until the value is \
                         sealed",
                    )?,
            ),
        };
        if let Some(marker) = &marker {
            if marker.algorithm() != form.secret.algorithm() {
                anyhow::bail!(
                    "Sealed marker uses {}, but its secret is configured for {}",
                    marker.algorithm().name(),
                    form.secret.algorithm().name()
                );
            }
        }
        Ok(Self {
            secret: form.secret,
            marker,
        })
    }
}

impl Value {
    pub(crate) fn open(
        &self,
        keyring: &mut Keyring,
        sources: &Sources,
        policy: &Policy,
        base: &Path,
    ) -> Result<Zeroizing<String>> {
        let marker = self.marker.as_ref().context(
            "The value is not sealed yet. Run `secenv seal --env-var <NAME>` and paste the marker into `value`",
        )?;
        self.secret
            .resolve(sources, policy, base)?
            .open(marker, keyring)
            .context("Failed to decrypt sealed value")
    }

    /// The marker for `plaintext`. The config is not rewritten.
    pub(crate) fn seal(
        &self,
        plaintext: &str,
        keyring: &Keyring,
        sources: &Sources,
        policy: &Policy,
        base: &Path,
    ) -> Result<Marker> {
        self.secret.resolve(sources, policy, base)?.seal(plaintext, keyring)
    }

    pub(super) fn source_variable(&self) -> Option<&SourceName> {
        self.secret.variable()
    }
}

#[cfg(test)]
mod tests {
    use {super::*, crate::sealed::Algorithm};

    impl Value {
        pub(crate) fn algorithm(&self) -> Algorithm {
            self.secret.algorithm()
        }

        pub(crate) fn is_sealed(&self) -> bool {
            self.marker.is_some()
        }
    }
}
