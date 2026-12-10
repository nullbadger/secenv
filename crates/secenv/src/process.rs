//! Process environment, provider commands, and crash hardening.
//!
//! Secret-source variables are captured once on the main thread and removed
//! from this process before any worker starts. The child and cloud CLIs then
//! receive the profile environment policy, not a vendor-specific allowlist.

use {
    anyhow::{Context, Result},
    std::{
        collections::HashMap,
        ffi::{OsStr, OsString},
        path::{Path, PathBuf},
        process::Command,
    },
    zeroize::Zeroizing,
};

pub(crate) const MAX_SECRET_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_DOCUMENT_BYTES: usize = 32 * 1024 * 1024;

const CHILD_EXACT: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "TERM",
    "TMPDIR",
    "TMP",
    "TEMP",
    "USERPROFILE",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
];

/// Process-wide limits and signals. Core dumps are disabled before any secret is read.
pub(crate) struct HostProcess;

impl HostProcess {
    /// Failure is ignored: some sandboxes reject `setrlimit`, and a dump is still worse than continuing.
    pub(crate) fn disable_core_dumps() {
        #[cfg(unix)]
        unsafe {
            let limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            let _ = libc::setrlimit(libc::RLIMIT_CORE, &limit);
        }
    }

    /// `process_group(0)` makes the child's pid the group id.
    #[cfg(unix)]
    pub(crate) fn signal_group(pid: u32, signal: i32) {
        unsafe {
            libc::kill(-(pid as i32), signal);
        }
    }
}

enum CapturedSecret {
    Value(Zeroizing<String>),
    NotUnicode,
}

/// Secret-source values taken from the process environment, which is then cleared.
pub(crate) struct SecretSources {
    names: Vec<String>,
    values: HashMap<String, CapturedSecret>,
}

impl SecretSources {
    pub(crate) fn empty() -> Self {
        Self {
            names: Vec::new(),
            values: HashMap::new(),
        }
    }

    /// Copy secret-source variables, then remove them from this process.
    ///
    /// Must run on the main thread before the async runtime starts. After that,
    /// another thread may be reading the environment and `remove_var` is unsound.
    pub(crate) fn capture(mut names: Vec<String>) -> Self {
        names.sort_unstable();
        names.dedup();
        names.retain(|name| !name.is_empty() && !name.contains('\0') && !name.contains('='));

        let mut values = HashMap::with_capacity(names.len());
        for name in &names {
            let captured = match std::env::var(name) {
                | Ok(value) => CapturedSecret::Value(Zeroizing::new(value)),
                | Err(std::env::VarError::NotUnicode(_)) => CapturedSecret::NotUnicode,
                | Err(std::env::VarError::NotPresent) => continue,
            };
            values.insert(name.clone(), captured);
        }

        for name in &names {
            // SAFETY: called from `main` before `Runtime::block_on`. No other thread
            // has been started, so nothing else can read or write the environment.
            unsafe { std::env::remove_var(name) };
        }

        Self { names, values }
    }

    pub(crate) fn names(&self) -> &[String] {
        &self.names
    }

    pub(crate) fn get(&self, name: &str) -> Result<String, std::env::VarError> {
        match self.values.get(name) {
            | Some(CapturedSecret::Value(value)) => Ok(value.to_string()),
            | Some(CapturedSecret::NotUnicode) => Err(std::env::VarError::NotUnicode(OsString::from(name))),
            | None => Err(std::env::VarError::NotPresent),
        }
    }

    #[cfg(test)]
    pub(crate) fn from_pairs(pairs: Vec<(String, String)>) -> Self {
        let names = pairs.iter().map(|(name, _)| name.clone()).collect();
        let values = pairs
            .into_iter()
            .map(|(name, value)| (name, CapturedSecret::Value(Zeroizing::new(value))))
            .collect();
        Self { names, values }
    }
}

/// How much of the host environment a child command may see.
#[derive(Clone, Debug)]
pub(crate) struct ChildEnvironment {
    inherit: bool,
    keep: Vec<String>,
}

impl ChildEnvironment {
    pub(crate) fn new(inherit: bool, keep: Option<&[String]>) -> Self {
        Self {
            inherit,
            keep: keep.map(|patterns| patterns.to_vec()).unwrap_or_default(),
        }
    }

    pub(crate) fn apply<C>(
        &self,
        command: &mut C,
        host: impl Iterator<Item = (OsString, OsString)>,
        sources: &SecretSources,
    ) -> Result<()>
    where
        C: EnvironmentCommand,
    {
        if self.clears() {
            let selected = self.select(host)?;
            command.clear_environment();
            for (key, value) in selected {
                command.set_environment(&key, &value);
            }
        }
        for name in sources.names() {
            command.remove_environment(name);
        }
        Ok(())
    }

    fn clears(&self) -> bool {
        !self.inherit || !self.keep.is_empty()
    }

    fn select(&self, host: impl Iterator<Item = (OsString, OsString)>) -> Result<Vec<(OsString, OsString)>> {
        let patterns = self.compile_keep()?;
        let mut selected = Vec::new();
        for (key, value) in host {
            let Some(name) = key.to_str() else {
                continue;
            };
            let builtin = !self.inherit && Self::is_builtin(name);
            let kept = patterns.iter().any(|pattern| Self::matches_full(pattern, name));
            if builtin || kept {
                selected.push((key, value));
            }
        }
        Ok(selected)
    }

    fn compile_keep(&self) -> Result<Vec<regex::Regex>> {
        self.keep
            .iter()
            .map(|pattern| {
                regex::Regex::new(pattern).with_context(|| format!("Invalid regex pattern in env.keep: '{pattern}'"))
            })
            .collect()
    }

    fn is_builtin(name: &str) -> bool {
        CHILD_EXACT.iter().any(|candidate| Self::names_match(name, candidate)) || name.starts_with("LC_")
    }

    fn matches_full(pattern: &regex::Regex, name: &str) -> bool {
        pattern
            .find(name)
            .is_some_and(|found| found.start() == 0 && found.end() == name.len())
    }

    fn names_match(left: &str, right: &str) -> bool {
        #[cfg(windows)]
        {
            left.eq_ignore_ascii_case(right)
        }
        #[cfg(not(windows))]
        {
            left == right
        }
    }
}

pub(crate) trait EnvironmentCommand {
    fn clear_environment(&mut self);
    fn set_environment(&mut self, key: &OsStr, value: &OsStr);
    fn remove_environment(&mut self, key: &str);
}

impl EnvironmentCommand for Command {
    fn clear_environment(&mut self) {
        self.env_clear();
    }

    fn set_environment(&mut self, key: &OsStr, value: &OsStr) {
        self.env(key, value);
    }

    fn remove_environment(&mut self, key: &str) {
        self.env_remove(key);
    }
}

impl EnvironmentCommand for tokio::process::Command {
    fn clear_environment(&mut self) {
        self.env_clear();
    }

    fn set_environment(&mut self, key: &OsStr, value: &OsStr) {
        self.env(key, value);
    }

    fn remove_environment(&mut self, key: &str) {
        self.env_remove(key);
    }
}

/// A cloud CLI invocation. It uses the profile environment policy and a trusted binary.
pub(crate) struct ProviderCommand;

impl ProviderCommand {
    pub(crate) fn prepare(program: &str, sources: &SecretSources, environment: &ChildEnvironment) -> Result<Command> {
        let binary = TrustedBinary::resolve(program)?;
        let mut command = Command::new(binary.path());
        environment.apply(&mut command, std::env::vars_os(), sources)?;
        command.env("PATH", binary.restricted_path());
        command.stdin(std::process::Stdio::null());
        Ok(command)
    }

    pub(crate) fn stderr_excerpt(stderr: &[u8]) -> String {
        const LIMIT: usize = 1024;
        let slice = if stderr.len() > LIMIT { &stderr[..LIMIT] } else { stderr };
        String::from_utf8_lossy(slice).replace('\0', "")
    }

    pub(crate) fn bounded_output(bytes: &[u8], limit: usize) -> Result<&[u8]> {
        if bytes.len() > limit {
            anyhow::bail!("Provider output exceeds the {limit} byte limit");
        }
        Ok(bytes)
    }
}

struct TrustedBinary {
    path: PathBuf,
}

impl TrustedBinary {
    fn resolve(program: &str) -> Result<Self> {
        let search = std::env::var_os("PATH").context("PATH is not set; cannot locate a provider CLI")?;
        for directory in std::env::split_paths(&search) {
            let candidate = directory.join(program);
            if !candidate.is_file() {
                continue;
            }
            if !Self::is_trusted(&candidate) {
                continue;
            }
            let path = candidate
                .canonicalize()
                .with_context(|| format!("Failed to canonicalize provider executable {}", candidate.display()))?;
            if !Self::is_trusted(&path) {
                continue;
            }
            return Ok(Self { path });
        }
        anyhow::bail!(
            "Could not find a trusted '{program}' executable on PATH. Refusing to run a provider from a world-writable \
             directory."
        )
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

    fn is_world_writable(path: &Path) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            std::fs::symlink_metadata(path)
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

    #[test]
    fn captured_sources_do_not_return_values_that_were_not_recorded() {
        let sources = SecretSources::from_pairs(vec![("SECENV_TEST_ONLY".to_string(), "secret".to_string())]);
        assert_eq!(sources.get("SECENV_TEST_ONLY").unwrap(), "secret");
        assert!(matches!(sources.get("OTHER"), Err(std::env::VarError::NotPresent)));
    }

    #[test]
    fn keep_patterns_match_the_whole_name_and_the_default_drops_injection_variables() {
        let policy = ChildEnvironment::new(false, Some(&["PATH".to_string(), "^LC_.*".to_string()]));
        let host = [
            ("PATH", "/usr/bin"),
            ("PATH_SECRET", "nope"),
            ("MY_PATH", "nope"),
            ("LC_ALL", "C"),
            ("LD_PRELOAD", "/tmp/evil.so"),
            ("HOME", "/home/user"),
            ("GITHUB_TOKEN", "token"),
        ]
        .into_iter()
        .map(|(key, value)| (OsString::from(key), OsString::from(value)));

        let selected = policy.select(host).unwrap();
        let names: Vec<_> = selected
            .iter()
            .filter_map(|(key, _)| key.to_str().map(str::to_owned))
            .collect();
        assert!(names.contains(&"PATH".to_string()), "{names:?}");
        assert!(names.contains(&"LC_ALL".to_string()), "{names:?}");
        assert!(names.contains(&"HOME".to_string()), "{names:?}");
        assert!(!names.iter().any(|name| name == "PATH_SECRET" || name == "MY_PATH"));
        assert!(!names.iter().any(|name| name == "LD_PRELOAD" || name == "GITHUB_TOKEN"));
    }

    #[test]
    fn inherit_without_keep_does_not_clear_and_invalid_keep_is_rejected() {
        let inherit = ChildEnvironment::new(true, None);
        assert!(!inherit.clears());

        let invalid = ChildEnvironment::new(false, Some(&["[".to_string()]));
        let error = invalid.select(std::iter::empty()).unwrap_err();
        assert!(error.to_string().contains("Invalid regex"), "{error}");
    }

    #[test]
    fn cloud_variables_are_not_special_cased() {
        let host = || {
            [
                ("HOME", "/home/user"),
                ("AWS_PROFILE", "dev"),
                ("CLOUDSDK_CORE_VERBOSITY", "debug"),
                ("LD_PRELOAD", "/tmp/evil.so"),
                ("HTTPS_PROXY", "http://proxy"),
            ]
            .into_iter()
            .map(|(key, value)| (OsString::from(key), OsString::from(value)))
        };
        let names = |policy: &ChildEnvironment| {
            policy
                .select(host())
                .unwrap()
                .into_iter()
                .filter_map(|(key, _)| key.to_str().map(str::to_owned))
                .collect::<Vec<_>>()
        };

        assert_eq!(names(&ChildEnvironment::new(false, None)), vec!["HOME".to_string()]);

        let kept = names(&ChildEnvironment::new(
            false,
            Some(&["^AWS_PROFILE$".to_string(), "^HTTPS_PROXY$".to_string()]),
        ));
        assert!(kept.contains(&"HOME".to_string()), "{kept:?}");
        assert!(kept.contains(&"AWS_PROFILE".to_string()), "{kept:?}");
        assert!(kept.contains(&"HTTPS_PROXY".to_string()), "{kept:?}");
        assert!(!kept
            .iter()
            .any(|name| name == "LD_PRELOAD" || name == "CLOUDSDK_CORE_VERBOSITY"));
    }

    #[cfg(unix)]
    #[test]
    fn world_writable_directories_are_not_trusted() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        assert!(!TrustedBinary::is_world_writable(directory.path()));
        let exposed = directory.path().join("exposed");
        std::fs::create_dir(&exposed).unwrap();
        std::fs::set_permissions(&exposed, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(TrustedBinary::is_world_writable(&exposed));
        assert!(!TrustedBinary::is_trusted(&exposed));
    }

    #[cfg(all(test, unix))]
    #[test]
    fn removes_environment_variables_from_child_processes() {
        let sources = SecretSources::from_pairs(vec![("SECENV_TEST_SEALED_SECRET".to_string(), "secret".to_string())]);
        let mut command = Command::new("sh");
        command
            .args(["-c", "[ -z \"${SECENV_TEST_SEALED_SECRET+x}\" ]"])
            .env("SECENV_TEST_SEALED_SECRET", "must-not-leak");

        ChildEnvironment::new(true, None)
            .apply(&mut command, std::iter::empty(), &sources)
            .unwrap();
        assert!(command.status().expect("failed to run test command").success());
    }
}
