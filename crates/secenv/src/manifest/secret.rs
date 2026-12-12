//! Where key material comes from, and which kind of secret it is.

use {
    super::content::{Encoded, Location},
    crate::{
        environment::{Policy, SourceName, Sources},
        password::Passphrase,
        provider::{aws, gcp},
        sealed::{self, Algorithm},
        ssh::{self, pkcs11},
    },
    anyhow::{Context, Result},
    serde::Deserialize,
    std::path::Path,
    zeroize::Zeroizing,
};

/// Where a secret string comes from.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Source {
    Literal(Encoded),
    File(Location),
    Env(SourceName),
    Gcp(gcp::Secret),
    Aws(aws::Secret),
}

impl Source {
    pub(crate) fn resolve(&self, sources: &Sources, policy: &Policy, base: &Path) -> Result<Zeroizing<String>> {
        match self {
            | Self::Literal(encoded) => encoded.text(),
            | Self::File(location) => location.read(base),
            | Self::Env(variable) => sources.get(variable),
            | Self::Gcp(secret) => secret.access(sources, policy).context("Failed to access GCP secret"),
            | Self::Aws(secret) => secret.access(sources, policy).context("Failed to access AWS secret"),
        }
    }

    fn variable(&self) -> Option<&SourceName> {
        match self {
            | Self::Env(variable) => Some(variable),
            | Self::Literal(_) | Self::File(_) | Self::Gcp(_) | Self::Aws(_) => None,
        }
    }
}

/// An SSH key: its text from a source, or a key that stays on a token. A token
/// key exists only here, so it cannot be configured as a passphrase.
#[derive(Debug, Deserialize)]
#[serde(from = "KeyForm")]
pub(crate) enum Key {
    Material(Source),
    Token(pkcs11::Key),
}

/// The config form: every source, and `pkcs11` beside them.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum KeyForm {
    Literal(Encoded),
    File(Location),
    Env(SourceName),
    Gcp(gcp::Secret),
    Aws(aws::Secret),
    Pkcs11(pkcs11::Key),
}

impl From<KeyForm> for Key {
    fn from(form: KeyForm) -> Self {
        match form {
            | KeyForm::Literal(encoded) => Self::Material(Source::Literal(encoded)),
            | KeyForm::File(location) => Self::Material(Source::File(location)),
            | KeyForm::Env(variable) => Self::Material(Source::Env(variable)),
            | KeyForm::Gcp(secret) => Self::Material(Source::Gcp(secret)),
            | KeyForm::Aws(secret) => Self::Material(Source::Aws(secret)),
            | KeyForm::Pkcs11(key) => Self::Token(key),
        }
    }
}

impl Key {
    pub(crate) fn resolve(&self, sources: &Sources, policy: &Policy, base: &Path) -> Result<ssh::Key> {
        match self {
            | Self::Material(source) => source.resolve(sources, policy, base).map(ssh::Key::Material),
            | Self::Token(key) => Ok(ssh::Key::Token(key.clone())),
        }
    }

    fn variable(&self) -> Option<&SourceName> {
        match self {
            | Self::Material(source) => source.variable(),
            | Self::Token(_) => None,
        }
    }
}

/// The key of a `secure` value, which is an age file for one SSH recipient.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Secret {
    Ssh(Key),
}

impl Secret {
    pub(crate) fn key(&self) -> &Key {
        match self {
            | Self::Ssh(key) => key,
        }
    }

    pub(super) fn variable(&self) -> Option<&SourceName> {
        self.key().variable()
    }
}

/// The secret of a sealed value or a sealed document.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Sealing {
    Ssh(Key),
    Argon2id(Argon2id),
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Argon2id {
    Xchacha20(Xchacha20),
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Xchacha20 {
    Poly1305(Source),
}

impl Sealing {
    pub(crate) fn algorithm(&self) -> Algorithm {
        match self {
            | Self::Ssh(_) => Algorithm::Ssh,
            | Self::Argon2id(_) => Algorithm::Argon2id,
        }
    }

    /// Fetch the key material. This can call a provider CLI.
    pub(crate) fn resolve(&self, sources: &Sources, policy: &Policy, base: &Path) -> Result<sealed::Secret> {
        match self {
            | Self::Ssh(key) => key.resolve(sources, policy, base).map(sealed::Secret::Ssh),
            | Self::Argon2id(Argon2id::Xchacha20(Xchacha20::Poly1305(source))) => source
                .resolve(sources, policy, base)
                .and_then(Passphrase::try_from)
                .map(sealed::Secret::Passphrase),
        }
        .context("Failed to load sealed encryption secret")
    }

    pub(super) fn variable(&self) -> Option<&SourceName> {
        match self {
            | Self::Ssh(key) => key.variable(),
            | Self::Argon2id(Argon2id::Xchacha20(Xchacha20::Poly1305(source))) => source.variable(),
        }
    }
}
