use {
    crate::{
        auth::ProfileAuth,
        aws::{AwsSecretManager, AwsSecretSpec},
        gcp::{GcpSecretManager, GcpSecretSpec},
        sealed::ResolvedSealedSecret,
    },
    anyhow::{Context, Result},
    base64::Engine,
    hocon::HoconLoader,
    path_clean::PathClean,
    semver::Version,
    serde::{Deserialize, Serialize},
    std::{
        collections::HashMap,
        fmt,
        path::{Path, PathBuf},
    },
    zeroize::{Zeroize, Zeroizing},
};

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EncodedValue {
    Literal(String),
    Base64(String),
}

impl Drop for EncodedValue {
    fn drop(&mut self) {
        match self {
            | Self::Literal(value) | Self::Base64(value) => value.zeroize(),
        }
    }
}

impl fmt::Debug for EncodedValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            | EncodedValue::Literal(_) => f.write_str("Literal(<redacted>)"),
            | EncodedValue::Base64(_) => f.write_str("Base64(<redacted>)"),
        }
    }
}

impl EncodedValue {
    pub(crate) fn decode(&self) -> Result<String> {
        let decoded = self.decode_bytes()?;
        String::from_utf8(decoded).context("Decoded value is not valid UTF-8")
    }

    pub(crate) fn decode_bytes(&self) -> Result<Vec<u8>> {
        match self {
            | EncodedValue::Literal(value) => Ok(value.as_bytes().to_vec()),
            | EncodedValue::Base64(value) => base64::engine::general_purpose::STANDARD
                .decode(value)
                .context("Failed to decode base64 value"),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct EncodedValueWrapper {
    #[serde(flatten)]
    pub(crate) inner: EncodedValue,
}

impl fmt::Debug for EncodedValueWrapper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncodedValueWrapper")
            .field("inner", &self.inner)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SecretAllocation {
    Literal(EncodedValue),
    File(String),
    Env(String),
    Gcp {
        secret: String,
        version: Option<String>,
    },
    Aws {
        secret: String,
        version: Option<String>,
        region: Option<String>,
    },
    /// RSA key on a PKCS#11 token. The PIN is prompted for and is not stored.
    Pkcs11(Pkcs11Key),
}

/// A PKCS#11 token key, such as a YubiKey PIV key. `module` is the local
/// library path. `id` is the hex CKA_ID; YubiKey PIV key-management is `03`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) struct Pkcs11Key {
    pub(crate) module: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) slot: Option<u64>,
}

impl Pkcs11Key {
    pub(crate) fn validate(&self) -> Result<()> {
        if self.module.is_empty() || self.module.contains('\0') {
            anyhow::bail!("PKCS#11 module path must be a non-empty path to a local library");
        }
        if let Some(id) = self.id.as_deref() {
            if id.is_empty() || id.contains('\0') {
                anyhow::bail!("PKCS#11 id must not be empty");
            }
        }
        if let Some(label) = self.label.as_deref() {
            if label.is_empty() || label.contains('\0') {
                anyhow::bail!("PKCS#11 label must not be empty");
            }
        }
        if let Some(serial) = self.serial.as_deref() {
            if serial.is_empty() || serial.contains('\0') {
                anyhow::bail!("PKCS#11 serial must not be empty");
            }
        }
        Ok(())
    }
}

impl fmt::Debug for SecretAllocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            | SecretAllocation::Literal(_) => f.write_str("Literal(<redacted>)"),
            | SecretAllocation::File(path) => write!(f, "File({})", path),
            | SecretAllocation::Env(variable) => write!(f, "Env(variable={})", variable),
            | SecretAllocation::Gcp { secret, .. } => write!(f, "Gcp(secret={})", secret),
            | SecretAllocation::Aws { secret, .. } => write!(f, "Aws(secret={})", secret),
            | SecretAllocation::Pkcs11(key) => {
                write!(f, "Pkcs11(module={}, id={:?})", key.module, key.id)
            },
        }
    }
}

impl SecretAllocation {
    pub(crate) fn resolve(
        &self,
        sources: &crate::process::SecretSources,
        environment: &crate::process::ChildEnvironment,
        base_dir: &Path,
    ) -> Result<String> {
        match self {
            | SecretAllocation::Literal(encoded_value) => encoded_value.decode(),
            | SecretAllocation::File(file_path) => Self::read_file(base_dir, file_path),
            | SecretAllocation::Env(variable) => {
                Self::resolve_environment_variable_with(variable, |name| sources.get(name))
            },
            | SecretAllocation::Gcp { secret, version } => {
                let spec = GcpSecretSpec {
                    secret: secret.clone(),
                    version: version.clone(),
                };
                GcpSecretManager
                    .access_secret(&spec, sources, environment)
                    .context("Failed to access GCP secret")
            },
            | SecretAllocation::Aws {
                secret,
                version,
                region,
            } => {
                let spec = AwsSecretSpec {
                    secret: secret.clone(),
                    version: version.clone(),
                    region: region.clone(),
                };
                AwsSecretManager
                    .access_secret(&spec, sources, environment)
                    .context("Failed to access AWS secret")
            },
            | SecretAllocation::Pkcs11(_) => {
                anyhow::bail!(
                    "A PKCS#11 token key is not a string secret. Use it as secret.ssh.pkcs11, not as a passphrase."
                )
            },
        }
    }

    pub(crate) fn environment_variable(&self) -> Option<&str> {
        match self {
            | Self::Env(variable) => Some(variable),
            | Self::Literal(_) | Self::File(_) | Self::Gcp { .. } | Self::Aws { .. } | Self::Pkcs11(_) => None,
        }
    }

    fn resolve_environment_variable_with<F>(variable: &str, lookup: F) -> Result<String>
    where
        F: FnOnce(&str) -> std::result::Result<String, std::env::VarError>,
    {
        if variable.is_empty() || variable.contains('=') || variable.contains('\0') {
            anyhow::bail!("Invalid environment variable name for secret source");
        }
        match lookup(variable) {
            | Ok(value) => Ok(value),
            | Err(std::env::VarError::NotPresent) => {
                anyhow::bail!("Environment variable '{}' is not set", variable)
            },
            | Err(std::env::VarError::NotUnicode(_)) => {
                anyhow::bail!("Environment variable '{}' is not valid Unicode", variable)
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct SecretAllocationWrapper {
    #[serde(flatten)]
    pub(crate) inner: SecretAllocation,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Secret {
    Ssh(SecretAllocationWrapper),
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            | Secret::Ssh(alloc) => write!(f, "Ssh({:?})", alloc),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct SecretWrapper {
    #[serde(flatten)]
    pub(crate) inner: Secret,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct Manifest {
    pub(crate) version: String,
    #[serde(skip)]
    source_path: PathBuf,
    #[serde(default)]
    pub(crate) profiles: HashMap<String, ManifestProfile>,
}

impl fmt::Debug for Manifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Manifest")
            .field("version", &self.version)
            .field("source_path", &self.source_path)
            .field("profiles", &format!("[{} profile(s)]", self.profiles.len()))
            .finish()
    }
}

impl Manifest {
    pub(crate) fn load(source_path: PathBuf) -> Result<Self> {
        let content = Zeroizing::new(
            std::fs::read_to_string(&source_path)
                .with_context(|| format!("Failed to read config file: {}", source_path.display()))?,
        );
        let mut manifest: Self = HoconLoader::new()
            .no_system()
            .strict()
            .load_str(&content)
            .with_context(|| format!("Failed to parse HOCON config: {}", source_path.display()))?
            .resolve()
            .with_context(|| format!("Failed to deserialize HOCON config: {}", source_path.display()))?;
        manifest.source_path = source_path;
        manifest.validate_version()?;
        manifest.validate_profiles()?;
        manifest.enforce_private_permissions()?;
        Ok(manifest)
    }

    pub(crate) fn source_directory(&self) -> Result<PathBuf> {
        self.source_path
            .parent()
            .map(PathBuf::from)
            .with_context(|| format!("Config file '{}' has no parent directory", self.source_path.display()))
    }

    pub(crate) fn validate_version(&self) -> Result<()> {
        // Local development builds are 0.0.0 and must still load example configs.
        #[cfg(debug_assertions)]
        if env!("CARGO_PKG_VERSION") == "0.0.0" {
            return Ok(());
        }

        Self::ensure_compatible_version(env!("CARGO_PKG_VERSION"), &self.version)
    }

    fn validate_profiles(&self) -> Result<()> {
        for (profile_name, profile) in &self.profiles {
            profile
                .validate()
                .with_context(|| format!("Invalid profile '{}'", profile_name))?;
        }
        Ok(())
    }

    /// Refuse a config another user can rewrite. Ciphertext and key paths in a
    /// writable file are not a trust boundary.
    #[cfg(unix)]
    pub(crate) fn enforce_private_permissions(&self) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::metadata(&self.source_path)
            .with_context(|| format!("Failed to inspect config file '{}'", self.source_path.display()))?;
        let mode = metadata.mode();
        if mode & 0o022 != 0 {
            anyhow::bail!(
                "Config file '{}' is group- or world-writable (mode {:04o}). Refusing to load it.",
                self.source_path.display(),
                mode & 0o777
            );
        }
        Ok(())
    }

    #[cfg(not(unix))]
    pub(crate) fn enforce_private_permissions(&self) -> Result<()> {
        Ok(())
    }

    /// Build an example manifest suitable for `init`.
    pub(crate) fn example(source_path: PathBuf) -> Self {
        let mut vars = HashMap::new();

        vars.insert(
            "APP_NAME".to_string(),
            ContentWrapper {
                inner: Content::Plain(EncodedValue::Literal("myapp".to_string())),
            },
        );

        vars.insert(
            "DB_HOST_EXAMPLE".to_string(),
            ContentWrapper {
                inner: Content::Plain(EncodedValue::Base64("bG9jYWxob3N0".to_string())),
            },
        );

        vars.insert(
            "SECRET_TOKEN_EXAMPLE".to_string(),
            ContentWrapper {
                inner: Content::Secure {
                    secret: SecretWrapper {
                        inner: Secret::Ssh(SecretAllocationWrapper {
                            inner: SecretAllocation::File("/path/to/id_ed25519".to_string()),
                        }),
                    },
                    value: EncodedValueWrapper {
                        inner: EncodedValue::Literal("-----BEGIN AGE ENCRYPTED FILE-----...".to_string()),
                    },
                },
            },
        );

        vars.insert(
            "API_KEY_EXAMPLE".to_string(),
            ContentWrapper {
                inner: Content::Secure {
                    secret: SecretWrapper {
                        inner: Secret::Ssh(SecretAllocationWrapper {
                            inner: SecretAllocation::Gcp {
                                secret: "projects/myproject/secrets/my-ssh-key".to_string(),
                                version: Some("latest".to_string()),
                            },
                        }),
                    },
                    value: EncodedValueWrapper {
                        inner: EncodedValue::Base64("<base64-encoded-age-file>".to_string()),
                    },
                },
            },
        );

        let mut files = HashMap::new();

        files.insert(
            "./config.json".to_string(),
            ContentWrapper {
                inner: Content::Plain(EncodedValue::Literal("{\"key\": \"value\"}".to_string())),
            },
        );

        files.insert(
            "./credentials.key".to_string(),
            ContentWrapper {
                inner: Content::Secure {
                    secret: SecretWrapper {
                        inner: Secret::Ssh(SecretAllocationWrapper {
                            inner: SecretAllocation::File("/path/to/id_ed25519".to_string()),
                        }),
                    },
                    value: EncodedValueWrapper {
                        inner: EncodedValue::Literal("-----BEGIN AGE ENCRYPTED FILE-----...".to_string()),
                    },
                },
            },
        );

        files.insert(
            "./aws-certificate.pem".to_string(),
            ContentWrapper {
                inner: Content::Aws {
                    secret: "my-app/certificates/tls-cert".to_string(),
                    version: None,
                    region: Some("us-east-1".to_string()),
                },
            },
        );

        files.insert(
            "./gcs-certificate.pem".to_string(),
            ContentWrapper {
                inner: Content::Gcs {
                    secret: "projects/myproject/secrets/tls-cert".to_string(),
                    version: Some("latest".to_string()),
                },
            },
        );

        let default_profile = ManifestProfile {
            auth: None,
            sealed: None,
            files,
            env: ManifestEnv {
                inherit: false,
                keep: Some(vec!["^PATH$".to_string(), "^LC_.*".to_string()]),
                vars,
                from: vec![FromLocationWrapper {
                    inner: FromLocation::Gcs {
                        secret: "projects/myproject/secrets/my-gcs-secret".to_string(),
                        version: Some("latest".to_string()),
                    },
                }],
            },
        };

        let mut profiles = HashMap::new();
        profiles.insert("default".to_string(), default_profile);

        Self {
            version: env!("CARGO_PKG_VERSION").to_string(),
            source_path,
            profiles,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) struct ManifestProfile {
    /// Optional system and profile-password gates. Absent means neither
    /// is required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) auth: Option<ProfileAuth>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) sealed: Option<SealedFiles>,

    #[serde(default)]
    pub(crate) files: HashMap<String, ContentWrapper>,

    #[serde(default)]
    pub(crate) env: ManifestEnv,
}

impl Manifest {
    fn ensure_compatible_version(cli_version: &str, config_version: &str) -> Result<()> {
        let cli_version = Version::parse(cli_version).context("Failed to parse CLI version")?;
        let config_version = Version::parse(config_version)
            .with_context(|| format!("Invalid version format in config: '{config_version}'"))?;
        if config_version.major != cli_version.major {
            anyhow::bail!(
            "Config version {config_version} is incompatible with CLI version {cli_version}. Major version mismatch."
        );
        }
        if config_version > cli_version {
            anyhow::bail!(
                "Config version {config_version} is newer than CLI version {cli_version}. Please upgrade the CLI."
            );
        }
        Ok(())
    }
}

impl ManifestProfile {
    fn validate(&self) -> Result<()> {
        if let Some(auth) = &self.auth {
            auth.validate()?;
        }
        for (path, content) in &self.files {
            if matches!(&content.inner, Content::Sealed { .. }) {
                anyhow::bail!(
                    "Temporary file '{}' uses sealed inline content, which is supported only in profile environment \
                     variables",
                    path
                );
            }
        }
        Ok(())
    }

    pub(crate) fn renders_files(&self) -> bool {
        if !self.files.is_empty() {
            return true;
        }
        self.sealed
            .as_ref()
            .is_some_and(|sealed| !sealed.files.is_empty() || !sealed.templates.is_empty())
    }

    pub(crate) fn secret_environment_variables(&self) -> impl Iterator<Item = &str> {
        self.sealed
            .iter()
            .flat_map(SealedFiles::environment_variables)
            .chain(
                self.files
                    .values()
                    .filter_map(ContentWrapper::secret_environment_variable),
            )
            .chain(
                self.env
                    .vars
                    .values()
                    .filter_map(ContentWrapper::secret_environment_variable),
            )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) struct SealedFiles {
    /// HOCON or JSON files replaced with their decrypted form for the command
    /// lifetime, then restored.
    #[serde(default)]
    pub(crate) files: HashMap<String, SealedFile>,

    /// Temporary output path to encrypted template path.
    #[serde(default)]
    pub(crate) templates: HashMap<String, SealedTemplate>,
}

impl SealedFiles {
    pub(crate) fn environment_variables(&self) -> impl Iterator<Item = &str> {
        self.files
            .values()
            .map(|file| &file.secret)
            .chain(self.templates.values().map(|template| &template.secret))
            .filter_map(SealedSecretWrapper::environment_variable)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SealedSecret {
    Ssh(SecretAllocationWrapper),
    Argon2id(Argon2id),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Argon2id {
    Xchacha20(Xchacha20),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Xchacha20 {
    Poly1305(SecretAllocationWrapper),
}

impl SealedSecret {
    pub(crate) fn allocation(&self) -> &SecretAllocationWrapper {
        match self {
            | Self::Ssh(allocation) | Self::Argon2id(Argon2id::Xchacha20(Xchacha20::Poly1305(allocation))) => {
                allocation
            },
        }
    }

    #[cfg(test)]
    pub(crate) fn password(inner: SecretAllocation) -> Self {
        Self::Argon2id(Argon2id::Xchacha20(Xchacha20::Poly1305(SecretAllocationWrapper {
            inner,
        })))
    }
}

impl fmt::Debug for SealedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            | Self::Ssh(allocation) => write!(f, "Ssh({:?})", allocation),
            | Self::Argon2id(allocation) => write!(f, "Argon2id({:?})", allocation),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct SealedSecretWrapper {
    #[serde(flatten)]
    pub(crate) inner: SealedSecret,
}

impl SealedSecretWrapper {
    fn environment_variable(&self) -> Option<&str> {
        self.inner.allocation().inner.environment_variable()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) struct SealedFile {
    pub(crate) secret: SealedSecretWrapper,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) struct SealedTemplate {
    pub(crate) source: String,
    pub(crate) secret: SealedSecretWrapper,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FromLocation {
    File(String),
    #[serde(rename = "gcs")]
    Gcs {
        secret: String,
        version: Option<String>,
    },
    #[serde(rename = "aws")]
    Aws {
        secret: String,
        version: Option<String>,
        region: Option<String>,
    },
}

impl fmt::Debug for FromLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            | FromLocation::File(path) => write!(f, "File({})", path),
            | FromLocation::Gcs { secret, .. } => write!(f, "Gcs({})", secret),
            | FromLocation::Aws { secret, .. } => write!(f, "Aws({})", secret),
        }
    }
}

impl FromLocation {
    /// Fetch the raw string content from this source.
    pub(crate) fn resolve(
        &self,
        sources: &crate::process::SecretSources,
        environment: &crate::process::ChildEnvironment,
        base_dir: &Path,
    ) -> Result<String> {
        match self {
            | FromLocation::Gcs { secret, version } => {
                let spec = GcpSecretSpec {
                    secret: secret.to_string(),
                    version: version.as_ref().map(|v| v.to_string()),
                };
                GcpSecretManager.access_secret(&spec, sources, environment)
            },
            | FromLocation::Aws {
                secret,
                version,
                region,
            } => {
                let spec = AwsSecretSpec {
                    secret: secret.to_string(),
                    version: version.as_ref().map(|v| v.to_string()),
                    region: region.as_ref().map(|r| r.to_string()),
                };
                AwsSecretManager.access_secret(&spec, sources, environment)
            },
            | FromLocation::File(file_path) => {
                SecretAllocation::read_file(base_dir, file_path).context("Failed to read env file")
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct FromLocationWrapper {
    #[serde(flatten)]
    pub(crate) inner: FromLocation,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub(crate) struct ManifestEnv {
    /// Inherit the full host environment. The default is a small allowlist.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) inherit: bool,

    #[serde(default)]
    pub(crate) keep: Option<Vec<String>>,

    #[serde(default)]
    pub(crate) vars: HashMap<String, ContentWrapper>,

    #[serde(default)]
    pub(crate) from: Vec<FromLocationWrapper>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Content {
    Plain(EncodedValue),

    Secure {
        secret: SecretWrapper,
        value: EncodedValueWrapper,
    },

    Sealed {
        secret: SealedSecretWrapper,
        value: String,
    },

    /// Load content directly from a local file
    File(String),

    /// Load content directly from GCP Secret Manager
    #[serde(rename = "gcs")]
    Gcs {
        secret: String,
        version: Option<String>,
    },

    /// Load content directly from AWS Secrets Manager
    #[serde(rename = "aws")]
    Aws {
        secret: String,
        version: Option<String>,
        region: Option<String>,
    },
}

impl fmt::Debug for Content {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            | Content::Plain(_) => f.write_str("Plain(<redacted>)"),
            | Content::Secure { secret, .. } => write!(f, "Secure({:?})", secret),
            | Content::Sealed { secret, .. } => write!(f, "Sealed({:?})", secret),
            | Content::File(path) => write!(f, "File({})", path),
            | Content::Gcs { secret, .. } => write!(f, "Gcs({})", secret),
            | Content::Aws { secret, .. } => write!(f, "Aws({})", secret),
        }
    }
}

impl Content {
    pub(crate) fn resolve(
        &self,
        ssh_keys: &mut crate::ssh::SshKeyManager,
        sources: &crate::process::SecretSources,
        environment: &crate::process::ChildEnvironment,
        base_dir: &Path,
    ) -> Result<String> {
        match self {
            | Content::Plain(encoded_value) => encoded_value.decode(),
            | Content::Secure { secret, value } => {
                let ciphertext = value.inner.decode_bytes()?;
                if ciphertext.len() > crate::process::MAX_SECRET_BYTES {
                    anyhow::bail!(
                        "Encrypted value exceeds the {} byte limit",
                        crate::process::MAX_SECRET_BYTES
                    );
                }
                match &secret.inner {
                    | Secret::Ssh(allocation_wrapper) => ssh_keys
                        .decrypt_allocation(&allocation_wrapper.inner, &ciphertext, sources, environment, base_dir)
                        .context("Failed to decrypt value with SSH key"),
                }
            },
            | Content::Sealed { secret, value } => {
                ResolvedSealedSecret::load(secret, sources, environment, base_dir)?.open_marker(value, ssh_keys)
            },
            | Content::File(file_path) => SecretAllocation::read_file(base_dir, file_path),
            | Content::Gcs { secret, version } => {
                let spec = GcpSecretSpec {
                    secret: secret.clone(),
                    version: version.clone(),
                };
                GcpSecretManager
                    .access_secret(&spec, sources, environment)
                    .context("Failed to access GCP secret")
            },
            | Content::Aws {
                secret,
                version,
                region,
            } => {
                let spec = AwsSecretSpec {
                    secret: secret.clone(),
                    version: version.clone(),
                    region: region.clone(),
                };
                AwsSecretManager
                    .access_secret(&spec, sources, environment)
                    .context("Failed to access AWS secret")
            },
        }
    }

    pub(crate) fn seal(
        &self,
        plaintext: &str,
        ssh_keys: &crate::ssh::SshKeyManager,
        sources: &crate::process::SecretSources,
        environment: &crate::process::ChildEnvironment,
        base_dir: &Path,
    ) -> Result<String> {
        let Self::Sealed { secret, .. } = self else {
            anyhow::bail!("Environment variable is not configured as a sealed value");
        };
        if plaintext.len() > crate::process::MAX_SECRET_BYTES {
            anyhow::bail!("Plaintext exceeds the {} byte limit", crate::process::MAX_SECRET_BYTES);
        }
        ResolvedSealedSecret::load(secret, sources, environment, base_dir)?.seal_marker(plaintext, ssh_keys)
    }

    pub(crate) fn resolve_temporary_file(
        &self,
        ssh_keys: &mut crate::ssh::SshKeyManager,
        sources: &crate::process::SecretSources,
        environment: &crate::process::ChildEnvironment,
        base_dir: &Path,
    ) -> Result<String> {
        if matches!(self, Self::Sealed { .. }) {
            anyhow::bail!("Sealed inline content is supported only for profile environment variables");
        }
        self.resolve(ssh_keys, sources, environment, base_dir)
    }
}

impl SecretAllocation {
    fn read_file(base_dir: &Path, configured: &str) -> Result<String> {
        let path = Self::resolve_path(base_dir, configured)?;
        let metadata = std::fs::metadata(&path).with_context(|| format!("Failed to inspect '{}'", path.display()))?;
        if !metadata.is_file() {
            anyhow::bail!("'{}' is not a regular file", path.display());
        }
        if metadata.len() > crate::process::MAX_SECRET_BYTES as u64 {
            anyhow::bail!(
                "'{}' exceeds the {} byte limit",
                path.display(),
                crate::process::MAX_SECRET_BYTES
            );
        }
        let text =
            std::fs::read_to_string(&path).with_context(|| format!("Failed to read file: {}", path.display()))?;
        if text.len() > crate::process::MAX_SECRET_BYTES {
            anyhow::bail!(
                "'{}' exceeds the {} byte limit",
                path.display(),
                crate::process::MAX_SECRET_BYTES
            );
        }
        Ok(text)
    }

    fn resolve_path(base_dir: &Path, configured: &str) -> Result<PathBuf> {
        if configured.is_empty() || configured.contains('\0') {
            anyhow::bail!("File path must be a non-empty path without a null byte");
        }
        let path = Path::new(configured);
        let resolved = if path.is_absolute() {
            path.to_path_buf()
        } else {
            base_dir.join(path)
        };
        Ok(resolved.clean())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) struct ContentWrapper {
    #[serde(flatten)]
    pub(crate) inner: Content,
}

impl ContentWrapper {
    fn secret_environment_variable(&self) -> Option<&str> {
        match &self.inner {
            | Content::Secure { secret, .. } => match &secret.inner {
                | Secret::Ssh(allocation) => allocation.inner.environment_variable(),
            },
            | Content::Sealed { secret, .. } => secret.environment_variable(),
            | Content::Plain(_) | Content::File(_) | Content::Gcs { .. } | Content::Aws { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_profiles_remain_compatible() -> Result<()> {
        let manifest: Manifest = hocon::de::from_str(
            r#"
            version = "0.0.0"
            profiles.default.env.vars.APP_NAME.plain.literal = "myapp"
            "#,
        )?;

        let profile = manifest.profiles.get("default").context("Missing default profile")?;
        assert!(profile.sealed.is_none());
        assert!(profile.auth.is_none());
        Ok(())
    }

    #[test]
    fn parses_optional_profile_auth_independently() -> Result<()> {
        let verifier = crate::auth::ProfilePasswordVerifier::generate("profile-secret")?;
        let manifest: Manifest = hocon::de::from_str(&format!(
            r#"
            version = "0.0.0"
            profiles.system_only.auth.system = true
            profiles.password.auth.password = "{}"
            profiles.both.auth {{
              system = true
              password = "{}"
            }}
            "#,
            verifier.as_str(),
            verifier.as_str(),
        ))?;

        let system_only = &manifest.profiles["system_only"]
            .auth
            .as_ref()
            .context("Missing system auth")?;
        assert!(system_only.system);
        assert!(system_only.password.is_none());

        let password = &manifest.profiles["password"]
            .auth
            .as_ref()
            .context("Missing password auth")?;
        assert!(!password.system);
        password
            .password
            .as_ref()
            .context("Missing password verifier")?
            .verify("profile-secret")?;

        let both = &manifest.profiles["both"]
            .auth
            .as_ref()
            .context("Missing combined auth")?;
        assert!(both.system);
        assert!(both.password.is_some());
        Ok(())
    }

    #[test]
    fn rejects_unknown_auth_fields_and_weak_password_verifiers() {
        let unknown = hocon::de::from_str::<Manifest>(
            r#"
            version = "0.0.0"
            profiles.default.auth.touch_id = true
            "#,
        );
        assert!(unknown.is_err(), "unknown auth field should be rejected");

        let weak = hocon::de::from_str::<Manifest>(
            r#"
            version = "0.0.0"
            profiles.default.auth.password = "not-a-verifier"
            "#,
        );
        assert!(weak.is_err(), "malformed password verifier should be rejected");
    }

    #[test]
    fn parses_inline_sealed_profile_environment_values() -> Result<()> {
        let manifest: Manifest = hocon::de::from_str(
            r#"
            version = "0.0.0"
            profiles.default.env.vars {
              API_TOKEN.sealed {
                secret.ssh.gcp.secret = "projects/example/secrets/ssh-key"
                value = "ENC[SSH,Y2lwaGVydGV4dA==]"
              }
              DATABASE_PASSWORD.sealed {
                secret.argon2id.xchacha20.poly1305.env = "SECENV_DATABASE_PASSPHRASE"
                value = "ENC[ARGON2ID.XCHACHA20.POLY1305,Y2lwaGVydGV4dA==]"
              }
            }
            "#,
        )?;

        let vars = &manifest.profiles["default"].env.vars;
        assert!(matches!(
            vars["API_TOKEN"].inner,
            Content::Sealed {
                secret: SealedSecretWrapper {
                    inner: SealedSecret::Ssh(_),
                },
                ..
            }
        ));
        assert!(matches!(
            &vars["DATABASE_PASSWORD"].inner,
            Content::Sealed {
                secret: SealedSecretWrapper {
                    inner: SealedSecret::Argon2id(_),
                },
                value,
            } if value.starts_with("ENC[ARGON2ID.XCHACHA20.POLY1305,")
        ));
        Ok(())
    }

    #[test]
    fn seals_and_opens_inline_profile_environment_values() -> Result<()> {
        let secret = SealedSecretWrapper {
            inner: SealedSecret::password(SecretAllocation::Literal(EncodedValue::Literal(
                "high-entropy-passphrase".to_string(),
            ))),
        };
        let placeholder = Content::Sealed {
            secret: secret.clone(),
            value: String::new(),
        };
        let ssh_keys = crate::ssh::SshKeyManager::default();
        let marker = placeholder.seal(
            "database-password",
            &ssh_keys,
            &crate::process::SecretSources::empty(),
            &crate::process::ChildEnvironment::new(false, None),
            Path::new("."),
        )?;
        let content = Content::Sealed {
            secret: secret.clone(),
            value: marker,
        };
        let mut ssh_keys = crate::ssh::SshKeyManager::default();
        assert_eq!(
            content.resolve(
                &mut ssh_keys,
                &crate::process::SecretSources::empty(),
                &crate::process::ChildEnvironment::new(false, None),
                Path::new(".")
            )?,
            "database-password"
        );

        let unmarked = Content::Sealed {
            secret: secret.clone(),
            value: "database-password".to_string(),
        };
        assert!(unmarked
            .resolve(
                &mut ssh_keys,
                &crate::process::SecretSources::empty(),
                &crate::process::ChildEnvironment::new(false, None),
                Path::new(".")
            )
            .is_err());

        let mismatched = Content::Sealed {
            secret,
            value: "ENC[SSH,Y2lwaGVydGV4dA==]".to_string(),
        };
        assert!(format!(
            "{:#}",
            mismatched
                .resolve(
                    &mut ssh_keys,
                    &crate::process::SecretSources::empty(),
                    &crate::process::ChildEnvironment::new(false, None),
                    Path::new(".")
                )
                .unwrap_err()
        )
        .contains("configured for ARGON2ID.XCHACHA20.POLY1305"));
        assert!(mismatched
            .resolve_temporary_file(
                &mut ssh_keys,
                &crate::process::SecretSources::empty(),
                &crate::process::ChildEnvironment::new(false, None),
                Path::new(".")
            )
            .unwrap_err()
            .to_string()
            .contains("only for profile environment variables"));
        Ok(())
    }

    #[test]
    fn rejects_inline_sealed_temporary_files_during_manifest_validation() -> Result<()> {
        let manifest: Manifest = hocon::de::from_str(
            r#"
            version = "0.0.0"
            profiles = {
              default = {
                files = {
                  temporary = {
                    sealed = {
                      secret = {
                        argon2id.xchacha20.poly1305 = {
                          env = "SHOULD_NOT_BE_READ"
                        }
                      }
                      value = "ENC[ARGON2ID.XCHACHA20.POLY1305,Y2lwaGVydGV4dA==]"
                    }
                  }
                }
              }
            }
            "#,
        )?;

        let error = manifest.validate_profiles().unwrap_err();
        let message = format!("{:#}", error);
        assert!(
            message.contains("supported only in profile environment variables"),
            "{message}"
        );
        Ok(())
    }

    #[test]
    fn parses_profile_sealed_files_and_templates() -> Result<()> {
        let manifest: Manifest = hocon::de::from_str(
            r#"
            version = "0.0.0"
            profiles.default.sealed {
              files {
                "./application.conf" {
                  secret.ssh.gcp.secret = "projects/example/secrets/application-ssh-key"
                }
              }
              templates {
                "./credentials.json" {
                  source = "./credentials.json.sealed"
                  secret.argon2id.xchacha20.poly1305.gcp.secret = "projects/example/secrets/credentials-passphrase"
                }
              }
            }
            "#,
        )?;

        let sealed = manifest
            .profiles
            .get("default")
            .and_then(|profile| profile.sealed.as_ref())
            .context("Missing sealed profile configuration")?;
        assert_eq!(
            sealed
                .templates
                .get("./credentials.json")
                .map(|template| template.source.as_str()),
            Some("./credentials.json.sealed")
        );
        assert!(sealed.files.contains_key("./application.conf"));
        assert!(matches!(
            sealed.files["./application.conf"].secret.inner,
            SealedSecret::Ssh(SecretAllocationWrapper {
                inner: SecretAllocation::Gcp { .. }
            })
        ));
        assert!(matches!(
            sealed.templates["./credentials.json"].secret.inner,
            SealedSecret::Argon2id(Argon2id::Xchacha20(Xchacha20::Poly1305(SecretAllocationWrapper {
                inner: SecretAllocation::Gcp { .. },
            })))
        ));
        Ok(())
    }

    #[test]
    fn parses_environment_sealed_secret_sources() -> Result<()> {
        let manifest: Manifest = hocon::de::from_str(
            r#"
            version = "0.0.0"
            profiles.default.sealed {
              files {
                "./application.conf" {
                  secret.ssh.env = "SECENV_SSH_KEY"
                }
              }
              templates {
                "./credentials.json" {
                  source = "./credentials.json.sealed"
                  secret.argon2id.xchacha20.poly1305.env = "SECENV_PASSWORD"
                }
              }
            }
            "#,
        )?;

        let sealed = manifest.profiles["default"]
            .sealed
            .as_ref()
            .context("Missing sealed configuration")?;
        assert!(matches!(
            &sealed.files["./application.conf"].secret.inner,
            SealedSecret::Ssh(SecretAllocationWrapper {
                inner: SecretAllocation::Env(variable),
            }) if variable == "SECENV_SSH_KEY"
        ));
        assert!(matches!(
            &sealed.templates["./credentials.json"].secret.inner,
            SealedSecret::Argon2id(Argon2id::Xchacha20(Xchacha20::Poly1305(SecretAllocationWrapper {
                inner: SecretAllocation::Env(variable),
            }))) if variable == "SECENV_PASSWORD"
        ));
        let mut variables = sealed.environment_variables().collect::<Vec<_>>();
        variables.sort_unstable();
        assert_eq!(variables, vec!["SECENV_PASSWORD", "SECENV_SSH_KEY"]);
        Ok(())
    }

    #[test]
    fn collects_environment_sources_across_the_profile() -> Result<()> {
        let manifest: Manifest = hocon::de::from_str(
            r#"
            version = "0.0.0"
            profiles.default {
              sealed.files {
                "./application.conf" {
                  secret.ssh.env = "SECENV_SEALED_KEY"
                }
              }
              files {
                "./temporary.txt" {
                  secure {
                    secret.ssh.env = "SECENV_FILE_KEY"
                    value.literal = "encrypted"
                  }
                }
              }
              env.vars.TOKEN.secure {
                secret.ssh.env = "SECENV_ENV_KEY"
                value.literal = "encrypted"
              }
              env.vars.PASSWORD.sealed {
                secret.argon2id.xchacha20.poly1305.env = "SECENV_PASSWORD_KEY"
                value = "ENC[ARGON2ID.XCHACHA20.POLY1305,Y2lwaGVydGV4dA==]"
              }
            }
            "#,
        )?;

        let mut variables = manifest.profiles["default"]
            .secret_environment_variables()
            .collect::<Vec<_>>();
        variables.sort_unstable();
        assert_eq!(
            variables,
            vec![
                "SECENV_ENV_KEY",
                "SECENV_FILE_KEY",
                "SECENV_PASSWORD_KEY",
                "SECENV_SEALED_KEY"
            ]
        );
        Ok(())
    }

    #[test]
    fn parses_a_pkcs11_ssh_key_and_rejects_it_as_a_passphrase() -> Result<()> {
        let manifest: Manifest = hocon::de::from_str(
            r#"
            version = "0.0.0"
            profiles.local.env.vars.TOKEN.sealed {
              secret.ssh.pkcs11 {
                module = "/opt/homebrew/lib/libykcs11.dylib"
                id = "03"
                serial = "123456"
              }
              value = "ENC[SSH,Y2lwaGVydGV4dA==]"
            }
            "#,
        )?;
        let secret = match &manifest.profiles["local"].env.vars["TOKEN"].inner {
            | Content::Sealed { secret, .. } => &secret.inner,
            | _ => anyhow::bail!("expected a sealed value"),
        };
        assert!(matches!(
            secret,
            SealedSecret::Ssh(SecretAllocationWrapper {
                inner: SecretAllocation::Pkcs11(key),
            }) if key.id.as_deref() == Some("03")
        ));
        let SealedSecret::Ssh(allocation) = secret else {
            anyhow::bail!("expected an SSH secret");
        };
        let error = allocation
            .inner
            .resolve(
                &crate::process::SecretSources::empty(),
                &crate::process::ChildEnvironment::new(false, None),
                Path::new("."),
            )
            .unwrap_err();
        assert!(error.to_string().contains("not a string secret"));
        Ok(())
    }

    #[test]
    fn resolves_environment_sealed_secrets_without_exposing_invalid_values() -> Result<()> {
        let value =
            SecretAllocation::resolve_environment_variable_with(
                "SECENV_PASSWORD",
                |_| Ok("test-password".to_string()),
            )?;
        assert_eq!(value, "test-password");

        let missing = SecretAllocation::resolve_environment_variable_with("SECENV_PASSWORD", |_| {
            Err(std::env::VarError::NotPresent)
        })
        .unwrap_err();
        assert_eq!(missing.to_string(), "Environment variable 'SECENV_PASSWORD' is not set");

        let invalid = SecretAllocation::resolve_environment_variable_with("SECENV_PASSWORD", |_| {
            Err(std::env::VarError::NotUnicode(std::ffi::OsString::from("hidden-value")))
        })
        .unwrap_err();
        assert_eq!(
            invalid.to_string(),
            "Environment variable 'SECENV_PASSWORD' is not valid Unicode"
        );
        assert!(!invalid.to_string().contains("hidden-value"));
        assert!(SecretAllocation::resolve_environment_variable_with("A=B", |_| Ok(String::new())).is_err());
        assert!(SecretAllocation::resolve_environment_variable_with("", |_| Ok(String::new())).is_err());
        Ok(())
    }

    #[test]
    fn version_compatibility_rejects_a_newer_or_different_major_config() {
        assert!(Manifest::ensure_compatible_version("1.2.0", "1.2.0").is_ok());
        assert!(Manifest::ensure_compatible_version("1.2.0", "1.1.9").is_ok());
        assert!(Manifest::ensure_compatible_version("1.2.0", "1.3.0")
            .unwrap_err()
            .to_string()
            .contains("newer"));
        assert!(Manifest::ensure_compatible_version("1.2.0", "2.0.0")
            .unwrap_err()
            .to_string()
            .contains("Major"));
        assert!(Manifest::ensure_compatible_version("1.2.0", "not-a-version").is_err());
    }

    #[test]
    fn debug_output_redacts_secret_material_and_file_sources_keep_exact_bytes() -> Result<()> {
        let allocation = SecretAllocation::Literal(EncodedValue::Literal("super-secret".to_string()));
        let rendered = format!("{allocation:?}");
        assert!(rendered.contains("redacted"), "{rendered}");
        assert!(!rendered.contains("super-secret"));

        let directory = tempfile::tempdir()?;
        let path = directory.path().join("secret.txt");
        std::fs::write(&path, "value\n")?;
        let from_file = SecretAllocation::File(path.display().to_string()).resolve(
            &crate::process::SecretSources::empty(),
            &crate::process::ChildEnvironment::new(false, None),
            Path::new("."),
        )?;
        assert_eq!(from_file, "value\n");
        let relative = SecretAllocation::File("secret.txt".to_string()).resolve(
            &crate::process::SecretSources::empty(),
            &crate::process::ChildEnvironment::new(false, None),
            directory.path(),
        )?;
        assert_eq!(relative, "value\n");

        let invalid = EncodedValue::Base64("!!!!".to_string());
        assert!(invalid.decode().is_err());
        let binary = EncodedValue::Base64(base64::engine::general_purpose::STANDARD.encode([0xff, 0xfe]));
        assert!(binary.decode().unwrap_err().to_string().contains("UTF-8"));
        Ok(())
    }

    #[test]
    fn load_rejects_a_sealed_temporary_file() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("secenv.conf");
        std::fs::write(
            &path,
            concat!(
                "version = \"0.0.0\"\n",
                "profiles.local.files {\n",
                "  \"./secret.txt\" {\n",
                "    sealed {\n",
                "      secret.ssh.literal.literal = \"ssh-ed25519 AAAA comment\"\n",
                "      value = \"ENC[SSH,YQ==]\"\n",
                "    }\n",
                "  }\n",
                "}\n"
            ),
        )?;
        let error = Manifest::load(path).unwrap_err();
        assert!(format!("{error:#}").contains("supported only"), "{error:#}");
        Ok(())
    }

    #[test]
    fn parses_local_and_aws_sealed_secret_sources() -> Result<()> {
        let manifest: Manifest = hocon::de::from_str(
            r#"
            version = "0.0.0"
            profiles.default.sealed.files {
              "./literal.conf" {
                secret.ssh.literal.literal = "ssh-ed25519 AAAA comment"
              }
              "./file.conf" {
                secret.argon2id.xchacha20.poly1305.file = "password.txt"
              }
              "./aws-ssh.conf" {
                secret.ssh.aws.secret = "application/ssh-key"
              }
              "./aws.conf" {
                secret.argon2id.xchacha20.poly1305.aws.secret = "application/password"
              }
            }
            "#,
        )?;

        let files = &manifest.profiles["default"]
            .sealed
            .as_ref()
            .context("Missing sealed configuration")?
            .files;
        assert!(matches!(
            files["./literal.conf"].secret.inner,
            SealedSecret::Ssh(SecretAllocationWrapper {
                inner: SecretAllocation::Literal(EncodedValue::Literal(_)),
            })
        ));
        assert!(matches!(
            files["./file.conf"].secret.inner,
            SealedSecret::Argon2id(Argon2id::Xchacha20(Xchacha20::Poly1305(SecretAllocationWrapper {
                inner: SecretAllocation::File(_),
            })))
        ));
        assert!(matches!(
            files["./aws-ssh.conf"].secret.inner,
            SealedSecret::Ssh(SecretAllocationWrapper {
                inner: SecretAllocation::Aws { .. },
            })
        ));
        assert!(matches!(
            files["./aws.conf"].secret.inner,
            SealedSecret::Argon2id(Argon2id::Xchacha20(Xchacha20::Poly1305(SecretAllocationWrapper {
                inner: SecretAllocation::Aws { .. },
            })))
        ));
        Ok(())
    }
}
