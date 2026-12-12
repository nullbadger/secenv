//! Cloud secret stores, reached through each vendor's command-line tool.

pub(crate) mod aws;
pub(crate) mod gcp;

use {
    crate::environment::{Policy, Sources},
    anyhow::{Context, Result},
    serde::Deserialize,
    std::{
        ffi::{OsStr, OsString},
        path::{Path, PathBuf},
        process::Stdio,
    },
    zeroize::{Zeroize, Zeroizing},
};

/// One argument for a provider CLI. The CLI cannot take it for an option, and
/// it holds no control character.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(try_from = "String")]
pub(crate) struct Argument(String);

impl Argument {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Argument {
    type Error = anyhow::Error;

    /// The rejected text is not repeated. A value in the wrong field can be the
    /// secret itself.
    fn try_from(value: String) -> Result<Self> {
        if value.is_empty() || value.starts_with('-') || value.chars().any(char::is_control) {
            anyhow::bail!("The value must not be empty, start with '-', or hold a control character");
        }
        Ok(Self(value))
    }
}

impl AsRef<OsStr> for Argument {
    fn as_ref(&self) -> &OsStr {
        self.0.as_ref()
    }
}

impl std::fmt::Display for Argument {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// One run of a provider CLI with the profile environment policy.
pub(crate) struct Command {
    program: &'static str,
    command: std::process::Command,
}

impl Command {
    /// A secret is never larger than this once the CLI has encoded it.
    const MAX_OUTPUT_BYTES: usize = crate::manifest::MAX_SECRET_BYTES * 2;
    const MAX_ERROR_BYTES: usize = 1024;

    pub(crate) fn new(program: &'static str, sources: &Sources, policy: &Policy) -> Result<Self> {
        let binary = Binary::resolve(program)?;
        let mut command = std::process::Command::new(binary.path());
        policy.apply(&mut command, std::env::vars_os(), sources);
        command.env("PATH", binary.restricted_path());
        command.stdin(Stdio::null());
        Ok(Self { program, command })
    }

    /// Let `request` add its arguments.
    pub(crate) fn with(mut self, request: impl FnOnce(&mut std::process::Command)) -> Self {
        request(&mut self.command);
        self
    }

    /// Run the CLI. The result is what it printed.
    pub(crate) fn output(mut self) -> Result<Zeroizing<Vec<u8>>> {
        let mut output = self
            .command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .with_context(|| format!("Failed to execute {}", self.program))?;
        let printed = Zeroizing::new(std::mem::take(&mut output.stdout));
        let complaint = Self::excerpt(&output.stderr);
        output.stderr.zeroize();
        if !output.status.success() {
            anyhow::bail!("{} failed: {complaint}", self.program);
        }
        if printed.len() > Self::MAX_OUTPUT_BYTES {
            anyhow::bail!("Provider output exceeds the {} byte limit", Self::MAX_OUTPUT_BYTES);
        }
        Ok(printed)
    }

    fn excerpt(stderr: &[u8]) -> String {
        let slice = &stderr[..stderr.len().min(Self::MAX_ERROR_BYTES)];
        String::from_utf8_lossy(slice).replace('\0', "")
    }
}

/// A provider executable with no world-writable path component.
struct Binary {
    path: PathBuf,
}

impl Binary {
    fn resolve(program: &str) -> Result<Self> {
        let search = std::env::var_os("PATH").context("PATH is not set; cannot locate a provider CLI")?;
        Self::find(program, &search)
    }

    fn find(program: &str, search: &OsStr) -> Result<Self> {
        let mut refused = None;
        for directory in std::env::split_paths(search) {
            let candidate = directory.join(program);
            if !candidate.is_file() {
                continue;
            }
            let path = candidate
                .canonicalize()
                .with_context(|| format!("Failed to canonicalize provider executable {}", candidate.display()))?;
            if Self::is_trusted(&candidate) && Self::is_trusted(&path) {
                return Ok(Self { path });
            }
            refused.get_or_insert(candidate);
        }
        match refused {
            | Some(candidate) => anyhow::bail!(
                "Refusing to run '{}': the file or a directory above it is world-writable",
                candidate.display()
            ),
            | None => anyhow::bail!("Could not find '{program}' on PATH"),
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn restricted_path(&self) -> OsString {
        let mut directories = Vec::new();
        if let Some(parent) = self.path.parent() {
            directories.push(parent.to_path_buf());
        }
        for directory in Self::system_directories() {
            if directory.is_dir() && !Self::is_world_writable(&directory) {
                directories.push(directory);
            }
        }
        std::env::join_paths(directories).unwrap_or_else(|_| OsString::from("/usr/bin:/bin"))
    }

    fn system_directories() -> Vec<PathBuf> {
        [
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/usr/bin",
            "/bin",
            "/opt/homebrew/sbin",
            "/usr/sbin",
            "/sbin",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect()
    }

    fn is_trusted(path: &Path) -> bool {
        let mut current = Some(path);
        while let Some(component) = current {
            if Self::is_world_writable(component) {
                return false;
            }
            if component.parent() == Some(component) {
                break;
            }
            current = component.parent();
        }
        true
    }

    /// A symbolic link is judged by its target. Linux reports every link as mode 0777, and
    /// the directory that holds the link is checked on its own.
    fn is_world_writable(path: &Path) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(path)
                .map(|metadata| metadata.mode() & 0o002 != 0)
                .unwrap_or(true)
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    impl Command {
        /// Check the exact lookup before any end-to-end test starts a provider.
        pub(crate) fn assert_stand_in(program: &str, search: &OsStr, directory: &Path) {
            let binary = Binary::find(program, search).expect("provider fixture must be usable");
            assert_eq!(binary.path(), directory.join(program).canonicalize().unwrap());
        }
    }

    #[test]
    fn an_argument_cannot_be_an_option_and_is_not_repeated_when_refused() {
        assert_eq!(
            Argument::try_from("my-app/key".to_string()).unwrap().as_str(),
            "my-app/key"
        );
        for invalid in ["", "--endpoint-url=http://attacker.example", "-1", "a\nb", "a\0b"] {
            let error = Argument::try_from(invalid.to_string()).unwrap_err();
            assert!(invalid.is_empty() || !error.to_string().contains(invalid), "{error}");
        }
    }

    #[test]
    fn an_error_excerpt_is_bounded() {
        let long = vec![b'x'; Command::MAX_ERROR_BYTES * 2];
        assert_eq!(Command::excerpt(&long).len(), Command::MAX_ERROR_BYTES);
        assert_eq!(Command::excerpt(b"a\0b"), "ab");
    }

    #[cfg(unix)]
    #[test]
    fn world_writable_directories_are_not_trusted() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        assert!(!Binary::is_world_writable(directory.path()));
        let exposed = directory.path().join("exposed");
        std::fs::create_dir(&exposed).unwrap();
        std::fs::set_permissions(&exposed, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(Binary::is_world_writable(&exposed));
        assert!(!Binary::is_trusted(&exposed));

        // A real provider may be installed in /usr/bin. Test unsuccessful lookups
        // against this directory alone, without executing anything.
        let path = exposed.join("gcloud");
        std::fs::write(&path, "fixture").unwrap();
        let refused = Binary::find("gcloud", exposed.as_os_str()).err().unwrap();
        assert!(refused.to_string().contains("world-writable"));
        std::fs::remove_file(path).unwrap();
        let missing = Binary::find("gcloud", exposed.as_os_str()).err().unwrap();
        assert!(missing.to_string().contains("Could not find 'gcloud' on PATH"));
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_is_judged_by_its_target() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let binary = directory.path().join("aws-real");
        std::fs::write(&binary, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = directory.path().join("aws");
        std::os::unix::fs::symlink(&binary, &link).unwrap();
        assert!(!Binary::is_world_writable(&link));

        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o757)).unwrap();
        assert!(Binary::is_world_writable(&link));
        assert!(Binary::is_world_writable(&directory.path().join("missing")));
    }
}
