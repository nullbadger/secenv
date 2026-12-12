//! Google Cloud Secret Manager, through `gcloud`.

use {
    super::{Argument, Command},
    crate::environment::{Policy, Sources},
    anyhow::{Context, Result},
    base64::Engine,
    serde::Deserialize,
    zeroize::{Zeroize, Zeroizing},
};

/// One version of one secret.
#[derive(Clone, Debug, Deserialize)]
#[serde(try_from = "Reference")]
pub(crate) struct Secret {
    project: Argument,
    name: Argument,
    version: Argument,
}

/// The config form: `projects/<project>/secrets/<name>`, with the version in the
/// resource name or beside it.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
struct Reference {
    secret: String,
    #[serde(default)]
    version: Option<String>,
}

impl TryFrom<Reference> for Secret {
    type Error = anyhow::Error;

    /// The rejected text is not repeated. A value written into `secret` by
    /// mistake can be the secret itself.
    fn try_from(reference: Reference) -> Result<Self> {
        const EXPECTED: &str = "Invalid GCP secret resource. Expected 'projects/<project>/secrets/<name>'";

        let parts: Vec<&str> = reference.secret.split('/').collect();
        let (project, name, embedded) = match parts.as_slice() {
            | ["projects", project, "secrets", name] => (project, name, None),
            | ["projects", project, "secrets", name, "versions", version] => (project, name, Some(*version)),
            | _ => anyhow::bail!(EXPECTED),
        };
        if let (Some(embedded), Some(explicit)) = (embedded, reference.version.as_deref()) {
            if embedded != explicit {
                anyhow::bail!("The version in the GCP secret resource conflicts with the explicit version");
            }
        }
        let version = reference.version.as_deref().or(embedded).unwrap_or("latest");
        Ok(Self {
            project: Argument::try_from(project.to_string()).context(EXPECTED)?,
            name: Argument::try_from(name.to_string()).context(EXPECTED)?,
            // The conversion error is shown as one line, so the cause is part of it.
            version: Argument::try_from(version.to_string())
                .map_err(|error| anyhow::anyhow!("Invalid GCP secret version. {error}"))?,
        })
    }
}

impl Secret {
    pub(crate) fn access(&self, sources: &Sources, policy: &Policy) -> Result<Zeroizing<String>> {
        let payload = Command::new("gcloud", sources, policy)?
            .with(|command| self.request(command))
            .output()?;
        Self::decode(payload)
    }

    fn request(&self, command: &mut std::process::Command) {
        command
            .args(["secrets", "versions", "access"])
            .arg(&self.version)
            .args(["--quiet", "--format=get(payload.data)"])
            .arg("--secret")
            .arg(&self.name)
            .arg("--project")
            .arg(&self.project)
            // gcloud keeps a log file of every run. With an explicit format it
            // writes the payload into that file.
            .env("CLOUDSDK_CORE_DISABLE_FILE_LOGGING", "1");
    }

    fn decode(payload: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>> {
        let text = std::str::from_utf8(&payload)
            .context("GCP secret payload is not valid base64 text")?
            .trim();
        // Secret Manager's payload.data is standard base64. URL-safe is accepted
        // so older fixtures still decode.
        let mut decoded = base64::engine::general_purpose::STANDARD
            .decode(text)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(text))
            .context("GCP secret payload is not valid base64")?;
        if decoded.len() > crate::manifest::MAX_SECRET_BYTES {
            decoded.zeroize();
            anyhow::bail!(
                "GCP secret exceeds the {} byte limit",
                crate::manifest::MAX_SECRET_BYTES
            );
        }
        match String::from_utf8(decoded) {
            | Ok(value) => Ok(Zeroizing::new(value)),
            | Err(error) => {
                let mut bytes = error.into_bytes();
                bytes.zeroize();
                anyhow::bail!("Secret value is not valid UTF-8");
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Secret {
        fn parse(secret: &str, version: Option<&str>) -> Result<Self> {
            Self::try_from(Reference {
                secret: secret.to_string(),
                version: version.map(str::to_owned),
            })
        }

        fn encoded(text: &[u8]) -> Zeroizing<Vec<u8>> {
            Zeroizing::new(base64::engine::general_purpose::URL_SAFE.encode(text).into_bytes())
        }
    }

    #[test]
    fn a_resource_names_project_secret_and_one_version() -> Result<()> {
        let latest = Secret::parse("projects/project/secrets/name", None)?;
        assert_eq!(
            (latest.project.as_str(), latest.name.as_str(), latest.version.as_str()),
            ("project", "name", "latest")
        );
        assert_eq!(
            Secret::parse("projects/project/secrets/name/versions/7", None)?
                .version
                .as_str(),
            "7"
        );
        assert_eq!(
            Secret::parse("projects/project/secrets/name", Some("8"))?
                .version
                .as_str(),
            "8"
        );
        assert_eq!(
            Secret::parse("projects/project/secrets/name/versions/7", Some("7"))?
                .version
                .as_str(),
            "7"
        );

        let conflict = Secret::parse("projects/project/secrets/name/versions/7", Some("8")).unwrap_err();
        assert!(conflict.to_string().contains("conflicts"), "{conflict}");
        Ok(())
    }

    #[test]
    fn a_malformed_resource_is_refused_without_repeating_it() {
        for invalid in [
            "projects//secrets/name",
            "projects/project/secrets/name/garbage",
            "projects/project/secrets/name/versions/--help",
            "projects/--impersonate-service-account=x/secrets/name",
            "the-secret-value-itself",
        ] {
            let error = Secret::parse(invalid, None).unwrap_err();
            assert!(!format!("{error:#}").contains(invalid), "{error:#}");
        }
        assert!(Secret::parse("projects/project/secrets/name", Some("-1")).is_err());
    }

    /// gcloud writes the output of a run with an explicit format into its log
    /// file. The request turns that file off.
    #[test]
    fn the_request_names_the_version_and_turns_gcloud_file_logging_off() -> Result<()> {
        let mut command = std::process::Command::new("gcloud");
        Secret::parse("projects/project/secrets/name", Some("7"))?.request(&mut command);
        let arguments: Vec<_> = command
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            arguments,
            [
                "secrets",
                "versions",
                "access",
                "7",
                "--quiet",
                "--format=get(payload.data)",
                "--secret",
                "name",
                "--project",
                "project"
            ]
        );
        let logging = command
            .get_envs()
            .find(|(name, _)| *name == "CLOUDSDK_CORE_DISABLE_FILE_LOGGING")
            .and_then(|(_, value)| value);
        assert_eq!(logging, Some(std::ffi::OsStr::new("1")));
        Ok(())
    }

    #[test]
    fn a_decoded_secret_must_fit_even_when_the_cli_output_fits() {
        let payload = Secret::encoded(&vec![b'x'; crate::manifest::MAX_SECRET_BYTES + 1]);
        assert!(payload.len() < Command::MAX_OUTPUT_BYTES);
        assert!(Secret::decode(payload).unwrap_err().to_string().contains("byte limit"));
    }

    #[test]
    fn a_payload_is_base64_text_that_decodes_to_utf8() -> Result<()> {
        let mut encoded = Secret::encoded(b"secret with newline\n");
        encoded.push(b'\n');
        assert_eq!(Secret::decode(encoded)?.as_str(), "secret with newline\n");

        assert!(Secret::decode(Zeroizing::new(b"!!!!".to_vec())).is_err());
        let binary = Secret::decode(Secret::encoded(&[0xff, 0xfe])).unwrap_err();
        assert!(binary.to_string().contains("UTF-8"), "{binary}");
        Ok(())
    }
}
