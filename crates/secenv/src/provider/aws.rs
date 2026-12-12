//! AWS Secrets Manager, through `aws`.

use {
    super::{Argument, Command},
    crate::environment::{Policy, Sources},
    anyhow::{Context, Result},
    serde::Deserialize,
    zeroize::Zeroizing,
};

/// One secret, by name or ARN.
#[derive(Clone, Debug, Deserialize)]
#[serde(try_from = "Reference")]
pub(crate) struct Secret {
    id: Argument,
    version: Option<Version>,
    region: Option<Argument>,
}

/// AWS takes a staging label and a version id as different arguments.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Version {
    Stage(Argument),
    Id(Argument),
}

impl From<Argument> for Version {
    fn from(version: Argument) -> Self {
        match version.as_str() {
            | "AWSCURRENT" | "AWSPREVIOUS" | "AWSPENDING" => Self::Stage(version),
            | _ => Self::Id(version),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
struct Reference {
    secret: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    region: Option<String>,
}

impl TryFrom<Reference> for Secret {
    type Error = anyhow::Error;

    fn try_from(reference: Reference) -> Result<Self> {
        // The conversion error is shown as one line, so the cause is part of it.
        let argument = |value: String, field: &str| {
            Argument::try_from(value).map_err(|error| anyhow::anyhow!("Invalid AWS {field}. {error}"))
        };
        Ok(Self {
            id: argument(reference.secret, "secret name or ARN")?,
            version: reference
                .version
                .map(|version| argument(version, "secret version"))
                .transpose()?
                .map(Version::from),
            region: reference.region.map(|region| argument(region, "region")).transpose()?,
        })
    }
}

impl Secret {
    pub(crate) fn access(&self, sources: &Sources, policy: &Policy) -> Result<Zeroizing<String>> {
        let printed = Command::new("aws", sources, policy)?
            .with(|command| self.request(command))
            .output()?;
        let value = serde_json::from_slice::<Option<String>>(&printed)
            .map(|value| value.map(Zeroizing::new))
            .context("AWS SecretString output is not valid JSON")?
            .context("AWS secret does not contain SecretString")?;
        if value.len() > crate::manifest::MAX_SECRET_BYTES {
            anyhow::bail!(
                "AWS secret exceeds the {} byte limit",
                crate::manifest::MAX_SECRET_BYTES
            );
        }
        Ok(value)
    }

    fn request(&self, command: &mut std::process::Command) {
        command
            .args(["secretsmanager", "get-secret-value", "--secret-id"])
            .arg(&self.id)
            .args(["--query", "SecretString", "--output", "json"]);
        match &self.version {
            | Some(Version::Stage(stage)) => {
                command.arg("--version-stage").arg(stage);
            },
            | Some(Version::Id(id)) => {
                command.arg("--version-id").arg(id);
            },
            | None => {},
        }
        if let Some(region) = &self.region {
            command.arg("--region").arg(region);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Secret {
        fn parse(secret: &str, version: Option<&str>, region: Option<&str>) -> Result<Self> {
            Self::try_from(Reference {
                secret: secret.to_string(),
                version: version.map(str::to_owned),
                region: region.map(str::to_owned),
            })
        }

        fn arguments(&self) -> Vec<String> {
            let mut command = std::process::Command::new("aws");
            self.request(&mut command);
            command
                .get_args()
                .map(|argument| argument.to_string_lossy().into_owned())
                .collect()
        }
    }

    #[test]
    fn a_staging_label_and_a_version_id_are_different_arguments() -> Result<()> {
        let stage = Secret::parse("name", Some("AWSCURRENT"), Some("eu-west-1"))?;
        assert_eq!(
            stage.arguments()[8..],
            ["--version-stage", "AWSCURRENT", "--region", "eu-west-1"]
        );

        let identifier = Secret::parse("name", Some("01234567-89ab-cdef-0123-456789abcdef"), None)?;
        assert_eq!(
            identifier.arguments()[8..],
            ["--version-id", "01234567-89ab-cdef-0123-456789abcdef"]
        );

        assert_eq!(
            Secret::parse("my-app/key", None, None)?.arguments(),
            [
                "secretsmanager",
                "get-secret-value",
                "--secret-id",
                "my-app/key",
                "--query",
                "SecretString",
                "--output",
                "json"
            ]
        );
        Ok(())
    }

    #[test]
    fn no_field_can_be_taken_for_an_option() {
        assert!(Secret::parse("--endpoint-url=http://attacker.example", None, None).is_err());
        assert!(Secret::parse("name", Some("--profile=other"), None).is_err());
        assert!(Secret::parse("name", None, Some("--debug")).is_err());
        assert!(Secret::parse("", None, None).is_err());
    }
}
