use {
    anyhow::{Context, Result},
    std::process::{Command, Stdio},
    zeroize::Zeroize,
};

#[derive(Debug, Clone)]
pub(crate) struct AwsSecretSpec {
    // Secret name or ARN: arn:aws:secretsmanager:{region}:{account-id}:secret:{secret-name}
    pub(crate) secret: String,
    // Optional version identifier
    pub(crate) version: Option<String>,
    // Optional region override
    pub(crate) region: Option<String>,
}

impl AwsSecretSpec {
    /// Determine whether a version string is a known AWS version stage label.
    fn is_version_stage(version: &str) -> bool {
        matches!(version, "AWSCURRENT" | "AWSPREVIOUS" | "AWSPENDING")
    }

    /// Apply the version argument to the AWS CLI command.
    fn apply_version_arg(&self, cmd: &mut Command) {
        if let Some(version) = &self.version {
            if Self::is_version_stage(version) {
                cmd.arg("--version-stage").arg(version);
            } else {
                cmd.arg("--version-id").arg(version);
            }
        }
    }
}

pub(crate) struct AwsSecretManager;

impl AwsSecretManager {
    pub(crate) fn access_secret(
        &self,
        spec: &AwsSecretSpec,
        sources: &crate::process::SecretSources,
        environment: &crate::process::ChildEnvironment,
    ) -> Result<String> {
        let mut cmd = crate::process::ProviderCommand::prepare("aws", sources, environment)?;
        cmd.args(["secretsmanager", "get-secret-value"])
            .arg("--secret-id")
            .arg(&spec.secret)
            .arg("--query")
            .arg("SecretString")
            .arg("--output")
            .arg("json");

        spec.apply_version_arg(&mut cmd);

        if let Some(region) = &spec.region {
            cmd.arg("--region").arg(region);
        }

        let mut output = cmd
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .context("Failed to execute aws CLI to access secret")?;

        if !output.status.success() {
            let excerpt = crate::process::ProviderCommand::stderr_excerpt(&output.stderr);
            let error = anyhow::anyhow!("aws CLI failed: {excerpt}");
            output.stdout.zeroize();
            output.stderr.zeroize();
            return Err(error);
        }
        output.stderr.zeroize();
        crate::process::ProviderCommand::bounded_output(&output.stdout, crate::process::MAX_SECRET_BYTES * 2)?;

        let value = serde_json::from_slice::<Option<String>>(&output.stdout);
        output.stdout.zeroize();
        let value = value
            .context("AWS SecretString output is not valid JSON")?
            .context("AWS secret does not contain SecretString")?;
        if value.len() > crate::process::MAX_SECRET_BYTES {
            anyhow::bail!("AWS secret exceeds the {} byte limit", crate::process::MAX_SECRET_BYTES);
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_stage_and_version_id_are_different_arguments() {
        let stage = AwsSecretSpec {
            secret: "name".to_string(),
            version: Some("AWSCURRENT".to_string()),
            region: Some("eu-west-1".to_string()),
        };
        let mut command = Command::new("aws");
        stage.apply_version_arg(&mut command);
        command.arg("--region").arg(stage.region.as_deref().unwrap());
        let arguments: Vec<_> = command
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            arguments,
            vec!["--version-stage", "AWSCURRENT", "--region", "eu-west-1"]
        );

        let identifier = AwsSecretSpec {
            secret: "name".to_string(),
            version: Some("01234567-89ab-cdef-0123-456789abcdef".to_string()),
            region: None,
        };
        let mut command = Command::new("aws");
        identifier.apply_version_arg(&mut command);
        let arguments: Vec<_> = command
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect();
        assert_eq!(arguments, vec!["--version-id", "01234567-89ab-cdef-0123-456789abcdef"]);
    }
}
