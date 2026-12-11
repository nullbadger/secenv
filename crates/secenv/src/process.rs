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

/// A process id that is safe to signal. It is above 1, so a signal can never go to
/// secenv's own group, to every process, or to init.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ProcessId(i32);

impl ProcessId {
    fn new(id: u32) -> Option<Self> {
        i32::try_from(id).ok().filter(|id| *id > 1).map(Self)
    }

    /// True when the process has exited and its parent has not collected it.
    /// `kill` still finds such a process. A command is left in this state when
    /// secenv is killed in a container whose first process does not reap.
    ///
    /// Only Linux reports the state. Elsewhere this is always false.
    #[cfg(unix)]
    fn is_unreaped(self) -> bool {
        #[cfg(target_os = "linux")]
        {
            // The file reads `<id> (<name>) <state> ...`. The name can hold ") "
            // itself, so the state is what follows the last one.
            std::fs::read_to_string(format!("/proc/{}/stat", self.0)).is_ok_and(|stat| {
                stat.rsplit_once(") ")
                    .is_some_and(|(_, state)| state.starts_with(['Z', 'X']))
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }
}

/// The command secenv started: one process, or the process group it leads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CommandTarget {
    Process(ProcessId),
    Group(ProcessId),
}

impl CommandTarget {
    pub(crate) fn process(id: u32) -> Option<Self> {
        ProcessId::new(id).map(Self::Process)
    }

    pub(crate) fn group(id: u32) -> Option<Self> {
        ProcessId::new(id).map(Self::Group)
    }

    /// The process secenv started. A group is led by it.
    #[cfg(unix)]
    fn first_process(self) -> ProcessId {
        match self {
            | Self::Process(id) | Self::Group(id) => id,
        }
    }
}

impl std::fmt::Display for CommandTarget {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            | Self::Process(ProcessId(id)) => write!(formatter, "process {id}"),
            | Self::Group(ProcessId(id)) => write!(formatter, "group {id}"),
        }
    }
}

impl std::str::FromStr for CommandTarget {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let (kind, id) = text.split_once(' ').context("Expected '<kind> <id>'")?;
        let id = id.parse::<u32>().context("Process id is not a number")?;
        let target = match kind {
            | "process" => Self::process(id),
            | "group" => Self::group(id),
            | _ => anyhow::bail!("Unknown command target kind '{kind}'"),
        };
        target.context("Process id is out of range")
    }
}

/// Process-wide limits and signals. Core dumps are disabled before any secret is read.
pub(crate) struct HostProcess;

impl HostProcess {
    /// Failure is ignored: some sandboxes reject `setrlimit`, and a dump is still worse than continuing.
    pub(crate) fn disable_core_dumps() {
        #[cfg(unix)]
        {
            let limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: `setrlimit` only reads the struct it is given, and `limit` outlives the call.
            let _ = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) };
        }
    }

    /// Write one line to stderr.
    ///
    /// `eprintln!` panics when stderr cannot be written. That is the case after
    /// the terminal was closed, and cleanup has to go on then. A line that cannot
    /// be written is dropped.
    pub(crate) fn report(line: std::fmt::Arguments<'_>) {
        // The test harness captures the print macros only.
        #[cfg(test)]
        eprintln!("{line}");
        #[cfg(not(test))]
        {
            use std::io::Write;
            let _ = writeln!(std::io::stderr().lock(), "{line}");
        }
    }

    /// Send `signal` to the target. False when the target no longer exists.
    #[cfg(unix)]
    pub(crate) fn signal(target: CommandTarget, signal: i32) -> bool {
        let id = match target {
            | CommandTarget::Process(ProcessId(id)) => id,
            | CommandTarget::Group(ProcessId(id)) => -id,
        };
        // SAFETY: `kill` takes two integers and touches no memory of this process.
        unsafe { libc::kill(id, signal) == 0 }
    }

    /// Ask the target to exit. Kill what is left of it after `grace`, or as soon
    /// as the process secenv started has exited.
    #[cfg(unix)]
    pub(crate) fn stop(target: CommandTarget, grace: std::time::Duration) {
        if !Self::signal(target, libc::SIGTERM) {
            return;
        }
        let deadline = std::time::Instant::now() + grace;
        while std::time::Instant::now() < deadline {
            // Signal 0 delivers nothing. It only reports whether the target exists.
            if !Self::signal(target, 0) {
                return;
            }
            if target.first_process().is_unreaped() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        Self::signal(target, libc::SIGKILL);
    }

    /// True when this process is in the foreground group of `terminal`. Only that
    /// group receives the signals the keyboard generates.
    #[cfg(unix)]
    pub(crate) fn is_foreground(terminal: &std::fs::File) -> bool {
        use std::os::fd::AsRawFd;
        // SAFETY: `tcgetpgrp` reads the foreground group of a descriptor that `terminal` keeps
        // open. `getpgrp` takes no arguments and cannot fail.
        unsafe { libc::tcgetpgrp(terminal.as_raw_fd()) == libc::getpgrp() }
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
        let mut refused = None;
        for directory in std::env::split_paths(&search) {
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
        assert!(!TrustedBinary::is_world_writable(&link));

        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o757)).unwrap();
        assert!(TrustedBinary::is_world_writable(&link));
        assert!(TrustedBinary::is_world_writable(&directory.path().join("missing")));
    }

    /// The test never collects its child before the end, as a first process that
    /// does not reap never collects an orphan.
    #[cfg(target_os = "linux")]
    #[test]
    fn stop_does_not_wait_for_a_process_that_exited_unreaped() {
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let target = CommandTarget::process(child.id()).unwrap();
        assert!(!target.first_process().is_unreaped());

        let grace = std::time::Duration::from_secs(5);
        let started = std::time::Instant::now();
        HostProcess::stop(target, grace);
        assert!(started.elapsed() < grace, "waited for a process that had exited");
        assert!(HostProcess::signal(target, 0), "`kill` no longer finds the process");
        assert!(target.first_process().is_unreaped());

        child.wait().unwrap();
        assert!(!target.first_process().is_unreaped());
    }

    #[test]
    fn command_targets_round_trip_and_reject_unsafe_ids() {
        let group = CommandTarget::group(4242).unwrap();
        assert_eq!(group.to_string(), "group 4242");
        assert_eq!("group 4242".parse::<CommandTarget>().unwrap(), group);
        assert_eq!(
            "process 77".parse::<CommandTarget>().unwrap(),
            CommandTarget::process(77).unwrap()
        );

        // 0 would address secenv's own group, 1 is init, and a negative id is a group.
        assert!(CommandTarget::process(0).is_none());
        assert!(CommandTarget::group(1).is_none());
        assert!(CommandTarget::process(u32::MAX).is_none());
        for invalid in ["none", "group 0", "process -5", "thread 9", "group"] {
            assert!(invalid.parse::<CommandTarget>().is_err(), "{invalid}");
        }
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
