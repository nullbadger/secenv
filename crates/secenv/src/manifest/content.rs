//! What a profile puts into a variable or a file.

use {
    super::{sealed, secret::Secret},
    crate::{
        auth::Session,
        environment::{Policy, SourceName, Sources},
        provider::{aws, gcp},
        ssh::Keyring,
    },
    anyhow::{Context, Result},
    base64::Engine,
    path_clean::PathClean,
    serde::Deserialize,
    std::path::{Path, PathBuf},
    zeroize::{Zeroize, Zeroizing},
};

/// A path as the config writes it: not empty, and without a null byte.
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[serde(try_from = "String")]
pub(crate) struct Location(String);

impl TryFrom<String> for Location {
    type Error = anyhow::Error;

    fn try_from(path: String) -> Result<Self> {
        if path.is_empty() || path.contains('\0') {
            anyhow::bail!("A file path must not be empty or hold a null byte");
        }
        Ok(Self(path))
    }
}

impl std::fmt::Display for Location {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Location {
    /// The path below `base`, or the path itself when it is absolute. Links are
    /// not followed here.
    pub(crate) fn resolve(&self, base: &Path) -> PathBuf {
        let path = Path::new(&self.0);
        if path.is_absolute() {
            path.to_path_buf().clean()
        } else {
            base.join(path).clean()
        }
    }

    /// The text of the file: a secret, or an env file.
    pub(crate) fn read(&self, base: &Path) -> Result<Zeroizing<String>> {
        let path = self.resolve(base);
        let metadata = std::fs::metadata(&path).with_context(|| format!("Failed to inspect '{}'", path.display()))?;
        if !metadata.is_file() {
            anyhow::bail!("'{}' is not a regular file", path.display());
        }
        let too_large = |length: u64| length > super::MAX_SECRET_BYTES as u64;
        if too_large(metadata.len()) {
            anyhow::bail!(
                "'{}' exceeds the {} byte limit",
                path.display(),
                super::MAX_SECRET_BYTES
            );
        }
        let text = Zeroizing::new(
            std::fs::read_to_string(&path).with_context(|| format!("Failed to read file: {}", path.display()))?,
        );
        // The file can have grown since it was inspected.
        if too_large(text.len() as u64) {
            anyhow::bail!(
                "'{}' exceeds the {} byte limit",
                path.display(),
                super::MAX_SECRET_BYTES
            );
        }
        Ok(text)
    }
}

/// A value written into the config: as text, or as base64 that was decoded
/// when the config was read.
pub(crate) enum Encoded {
    Literal(Zeroizing<String>),
    Base64(Zeroizing<Vec<u8>>),
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum EncodedForm {
    Literal(String),
    Base64(String),
}

impl<'de> Deserialize<'de> for Encoded {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match EncodedForm::deserialize(deserializer)? {
            | EncodedForm::Literal(text) => Ok(Self::Literal(Zeroizing::new(text))),
            | EncodedForm::Base64(mut encoded) => {
                let decoded = base64::engine::general_purpose::STANDARD.decode(&encoded);
                encoded.zeroize();
                decoded
                    .map(|bytes| Self::Base64(Zeroizing::new(bytes)))
                    .map_err(|_| serde::de::Error::custom("the value is not valid base64"))
            },
        }
    }
}

impl std::fmt::Debug for Encoded {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            | Self::Literal(_) => "Literal(<redacted>)",
            | Self::Base64(_) => "Base64(<redacted>)",
        })
    }
}

impl Encoded {
    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            | Self::Literal(text) => text.as_bytes(),
            | Self::Base64(bytes) => bytes,
        }
    }

    pub(crate) fn text(&self) -> Result<Zeroizing<String>> {
        match self {
            | Self::Literal(text) => Ok(text.clone()),
            | Self::Base64(bytes) => std::str::from_utf8(bytes)
                .map(|text| Zeroizing::new(text.to_owned()))
                .ok()
                .context("Decoded value is not valid UTF-8"),
        }
    }
}

/// Content that secenv reads or decrypts: of a temporary file, or of a variable.
#[derive(Debug, Deserialize)]
#[serde(try_from = "Form")]
pub(crate) enum Content {
    Plain(Encoded),

    /// An age file for one SSH key.
    Secure {
        secret: Secret,
        value: Encoded,
    },

    /// The text of a local file.
    File(Location),

    /// A secret in GCP Secret Manager.
    Gcs(gcp::Secret),

    /// A secret in AWS Secrets Manager.
    Aws(aws::Secret),
}

/// A profile variable: content, or one sealed marker. A marker belongs to a
/// variable or to a document, never to a temporary file.
#[derive(Debug, Deserialize)]
#[serde(from = "Form")]
pub(crate) enum Variable {
    Sealed(sealed::Value),
    Content(Content),
}

/// The config form of both.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Form {
    Plain(Encoded),
    Secure { secret: Secret, value: Encoded },
    Sealed(sealed::Value),
    File(Location),
    Gcs(gcp::Secret),
    Aws(aws::Secret),
}

impl From<Form> for Variable {
    fn from(form: Form) -> Self {
        match form {
            | Form::Sealed(value) => Self::Sealed(value),
            | Form::Plain(encoded) => Self::Content(Content::Plain(encoded)),
            | Form::Secure { secret, value } => Self::Content(Content::Secure { secret, value }),
            | Form::File(location) => Self::Content(Content::File(location)),
            | Form::Gcs(secret) => Self::Content(Content::Gcs(secret)),
            | Form::Aws(secret) => Self::Content(Content::Aws(secret)),
        }
    }
}

impl TryFrom<Form> for Content {
    type Error = anyhow::Error;

    fn try_from(form: Form) -> Result<Self> {
        match Variable::from(form) {
            | Variable::Content(content) => Ok(content),
            | Variable::Sealed(_) => anyhow::bail!(
                "A temporary file cannot use sealed inline content, which is supported only in profile environment \
                 variables. Use sealed.templates for a file."
            ),
        }
    }
}

impl Content {
    /// Read or decrypt the content. This can call a provider CLI and can ask for
    /// a passphrase.
    pub(crate) fn resolve(
        &self,
        keyring: &mut Keyring,
        sources: &Sources,
        policy: &Policy,
        base: &Path,
    ) -> Result<Zeroizing<String>> {
        match self {
            | Self::Plain(encoded) => encoded.text(),
            | Self::Secure { secret, value } => {
                let ciphertext = value.bytes();
                if ciphertext.len() > super::MAX_SECRET_BYTES {
                    anyhow::bail!("Encrypted value exceeds the {} byte limit", super::MAX_SECRET_BYTES);
                }
                let key = secret.key().resolve(sources, policy, base)?;
                keyring
                    .decrypt(&key, ciphertext)
                    .context("Failed to decrypt value with SSH key")
            },
            | Self::File(location) => location.read(base),
            | Self::Gcs(secret) => secret.access(sources, policy).context("Failed to access GCP secret"),
            | Self::Aws(secret) => secret.access(sources, policy).context("Failed to access AWS secret"),
        }
    }

    pub(super) fn source_variable(&self) -> Option<&SourceName> {
        match self {
            | Self::Secure { secret, .. } => secret.variable(),
            | Self::Plain(_) | Self::File(_) | Self::Gcs(_) | Self::Aws(_) => None,
        }
    }
}

impl Variable {
    pub(crate) fn resolve(
        &self,
        session: &mut Session,
        sources: &Sources,
        policy: &Policy,
        base: &Path,
    ) -> Result<Zeroizing<String>> {
        match self {
            | Self::Sealed(value) => value.open(session, sources, policy, base),
            | Self::Content(content) => content.resolve(&mut session.keyring, sources, policy, base),
        }
    }

    pub(super) fn source_variable(&self) -> Option<&SourceName> {
        match self {
            | Self::Sealed(value) => value.source_variable(),
            | Self::Content(content) => content.source_variable(),
        }
    }
}
